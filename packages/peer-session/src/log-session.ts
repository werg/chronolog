import { isWord, LOG_WORDS, type JsonValue } from '@chronolog/protocol'
import { ACK_OUTBOX, ProgramRejectedError, SET_REDUCER, type DomainProgram, type OwnTopic, type TopicIntroducer } from '@chronolog/kernel'
import type { KeptProgram, ReducerProgram, SetReducerInput } from './introduced-topics.js'
import { type DomainFoldHeads, type DomainRows, type SharedMap, TopicPageMiss, decodeAnyEntry, draftOf, flowRulePermitsRead, isZkShownProof } from '@chronolog/kernel'
import type { ZkSeatRuntime } from '@chronolog/zk-seat'
import type { DomainReadSnapshot } from '@chronolog/materializer'
import { ASKED_MS, claimAsk, CLAIMS_LATEST_MS, CLAIMS_TOGETHER_MOST_MS, OwedClaims, waitsForClaim, type ClaimAsk, type ClaimPeers, type ClaimsTaken } from './claims-needed.js'
import { domainCut, DomainStates } from './log-session-states.js'
import { ContentPlaceMissing, type StateRef } from './domain-tree.js'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { TopicAffinityController } from './log-topic-affinity.js'
import { assertNamedStored, claimedContent, packResults, resultRoots, takeResults, type ResultNode } from './log-result-nodes.js'
import { exactNames, needsBindingSync, takesOver, syncBinding } from './binding-sync.js'
import { type EntryOffer, LOG_SERVICE_HOLDS_CONTENT_HASHES, PULL_HAVE_MAX, PULL_PAGE_ENTRIES, MAX_WANTED, PUT_CERTIFICATES_BATCH, PUT_CERTIFICATES_BYTES, REQUEST_FRESHNESS_MS, SUBMIT_BATCH_ENTRIES } from './log-session-wire-limits.js'
import type { FoldScratch } from './log-session-types.js'
import { HAS_DIGITS } from './log-session-types.js'
import { placeOfDomain } from './authority-acts.js'
import { isSealedAt } from './log-session-rules.js'
import { topicNotQueryable, unknownTopic } from './operation-error.js'
import { familyListing, authorityGenesisOf, metadataHiddenAt } from './log-session-genesis.js'
import { domainLabel, domainsOf, domainWith, foldEngineOptionsOf, fuelOf, GENESIS_POSITION, hasOrder, settlesTopics } from './domain-records.js'
import { AtHost, type HostWatch } from './at-host.js'
import type { LiveKept } from './live-topic-run.js'
import { EntryLogs, idBefore, type SealedCopy, entryRow, keptEntry, sealFor, shownOpenly, signerKeys, type WholeEntry, votedOn, votesDomain, votesRecord, type EntryLogHost, type EntrySource, type IncomingEntry, type KeptEntry, type TakenEntries, type TakeOptions, type Verdict, namedIn, type MadeHere, openSealing, readOpened, requestOf } from './entry-log.js'
import { idOfKey, type KeyOf, LogKeys, MAX_KEYS_ASKED, type WholeKey, wholeKeys } from './log-keys.js'
import { checkPullProgress, compareAuthored } from './log-entries.js'
import type { LogReadViewQueryResult } from './log-application.js'
import { takePictures, type PictureQuestion } from './picture.js'
import { seedStandardModules, STANDARD_PROGRAMS } from '@chronolog/materializer/std-modules'
import { standingAt, type FirstReads, type LogBase } from './log-session-checkpoint-format.js'
import { type FoldedEntry, type LogRows, logRowsAfter, NO_LOG_ROWS } from './log-rows.js'
import { certificateProblem, isSequencePolicy, packCertificate, sequenceBatchDigest, sequenceGenesisHead, sequenceMembers, unpackCertificate, type SequenceCertificate, type SequencePolicy } from './settled-sequence.js'
import { type ContentPlace, DeclaredContent } from './declared-content.js'
import { claimsIn, sealedClaim } from '@chronolog/derivations'
import { AuthorityRoots } from './authority-roots.js'
import { awaitsBatch, batchPlace, laneSegments, reachedBy, type LaneRecord, type LaneSegment } from './lane-records.js'
import type { LaneInput, SessionLanes } from './log-session-lane.js'
import type { HostedState, LogSessionOrderingAccess, PageTurn, SequenceHost, SessionOrdering } from './log-session-ordering.js'
import { CONTACT_MS, ContactClock, type ContactTime, type GivenUp } from './contact-clock.js'
import type { HeldSince, SequenceBinding, SequenceWait, Since, SettledBatch, ChainEnd, HeldCertificate } from './sequence-runtime.js'
import type { ResolveRegistry } from './log-session-finality.js'
import type { AddedToRestored, ServiceCursor, StoredCertificate, StoredRefusal, LoadedSessionState, OwnMove, StoredOutboxItem } from './log-session-store.js'
import { systemClock } from './clock.js'
import { SessionVotes, type SessionVotesHost } from './log-session-votes.js'
import type { HeldNow } from './log-session-closings.js'
import { SessionMembers, withSettled, type Settled } from './log-session-members.js'
import type { UsedEntry } from './log-session-places.js'
import type { SessionTags, TagGroups, TagLink, TagRelay } from './log-session-tags.js'
import type { SessionPresence } from './log-session-presence.js'
import { endsPeriod, holdsFromMs, settlingTimes, votersFixedMs, VOTING_PERIODS } from './periods.js'
import type { Bare, OwnVote } from './own-votes.js'
import type { VerifierHeldFact } from './finality-call.js'
import { DEFAULT_SETTLEMENT, reckonsWithLiars, staticSignerSegments, type FactDecision, type NamedEnd, type DomainDecisions, type HeldFact, type ResolvedSettlement, type SignerSegment, type Stretch, settlementOf, stretchesOf, voteWeight } from './log-anchors.js'
import { mayLie, voteWeights } from './vote-decision.js'
import { ANCHOR_QUORUM_PROGRAM } from './finality-anchor-quorum.js'
import { type OwnStanding, type OwnWrite, LATE_HOLD_MS, latestOut, writesFollowing } from './log-late-writes.js'
import { DueWork } from './due-work.js'
import { readOrWrite } from './log-head-start.js'
import { AskBudget, askedPause, CLOCK_NOISE_MS, closesThrough, DEADLINES_EACH, DEADLINES_KEPT, deadlineDates, type OpenDate, type Rush, rushed, voteDueAt, type VotePace } from './vote-due.js'
import type { OrderedRules } from './ordered-rules.js'
import type { BootRequest, CertificatePage, DomainFinality, DomainReached, AppStateCut, FactStatus, LogCheckpoint, GivenEntry, SubmitEntriesParams, SubmittedEntry, StoredLogEntry, VerifierBinding } from './log-session-types.js'
import { SessionFinality } from './log-session-finality.js'
import { BATCH_INTERPRETER_REF, DEFAULT_INTERPRETER, DEFAULT_SQLITE_BUILTIN, QUICKJS_INTERPRETER_REF, SEQUENCE_REGISTRY, SQLITE_BUILTIN_REF, STANDARD_REGISTRY, ZK_SHOWN_PROFILE, ZK_SHOWN_VERIFIER_REF, type RegistryKind } from './program-registry.js'
import { PROGRAM_MAX_BYTES, programRef } from './program-bodies.js'
import type { ExportCache, ExportCacheStats } from './domain-exports.js'

/** A source of program bodies: a peer link (`PeerFactLink.fetchBody`). */
/** A peer link as committee drivers use it (`LogSession.attachCommittee`), and for entries that were let go too soon. */
interface CommitteeLink {
  /** Ask the peer for these copies of entries. */
  askEntries(domain: string, copies: readonly string[]): void
  sendCommitteeFrame(domain: string, frame: Uint8Array): void
  /** Tell the peer the domains whose committee frames this device takes. */
  sendSeats(domains: readonly string[]): void
}

interface BodyPeer {
  fetchBody(ref: string, options?: { readonly signal?: AbortSignal }): Promise<Uint8Array | null>
  /**
   * Ask the peer for the checkpoint it offers of `domain` (`LogSession.peerCheckpoint`): its claim
   * and bundle location, with the bundle's content nodes already taken into this device's CAS
   * (checked against their hashes), or null. Nothing in it is trusted: `installCheckpoints` checks it.
   */
  fetchCheckpoint?(domain: string, options?: { readonly signal?: AbortSignal; readonly timeoutMs?: number }): Promise<LogCheckpoint | null>
  /** Whether whoever is there reads every private domain that this device knows of. */
  readsAll?(): boolean
  /** Resolves once the link has nothing being reconciled or sent (the authority it carries is in). */
  settled?(): Promise<void>
  /** Ask the peer for public content nodes (`PeerFactLink.fetchNodes`): those it gives, each checked against its hash. */
  fetchNodes?(hashes: readonly string[], options?: { readonly signal?: AbortSignal }): Promise<readonly { readonly hash: string; readonly encoded: Uint8Array }[]>
}
import type { Approver } from './log-approver.js'
import type { DomainDecisionRecord } from './finality-runtime.js'
import type { LogCheckpointBase } from './log-session-store.js'
import { principalIdSync, assertKnownOptions, bytesToHex, equalBytes, optionKeys, perfCount, perfTimeAsync, reportFault, sha256Sync, principalOf, type PrincipalId, hexToBytes, ROOT_TOPIC, templateOf, sameStep, NO_STEP, type StepName } from '@chronolog/canonical'
import { PAGE, USUAL_WAIT_MS, type EndsNamed, type Place } from '@chronolog/authority'
import { preloadRights } from '@chronolog/authority/rights'
import { preloadMLDSA65 } from '@chronolog/protocol/primitives'
import { deriveMapPlaceKey, extractPrivatePathSalt, isStateTreeLoaded, preloadStateTree, Tree, type PlaceKey } from '@chronolog/state-tree'
import { epochKeyCommitment, hostFaultIn, mldsa65PublicKeyFromSeedSync, throwHostFault, type HostFaultError } from '@chronolog/crypto'
import { LEAST_NOTICE_MS, entryCopy, commandIdOf, markName, onceMark, outboxPurposeContext, prewarmSignatures, readShownRequest, saltOnceMark, sealingDigest, showRequest, requestId, type EntryRequest, type OutboxRow, DomainFoldEngine, FoldInterruptedError, encodeKernelCbor, type FoldRow, type FoldedFact, type UsageVector, type LogRules, type CommandOutcomeRecord, type EntrySealing, type EntryStatement, type Vote, type LogEntry, type FoldInterruption, type PendingStep, type WriteResult, RESULTS_MAX, type ComputeRunner, type ComputePriority, type SignatureCheck, type VerifierJetRegistry, type ShownCheck, computeTotalFuel, computingFuel, DEFAULT_COST_SCHEDULE, meteredUsage } from '@chronolog/kernel'
import type { NegentropyItem } from '@chronolog/kernel/negentropy'
import { CasMissingNodeError, ContentAddressedStore, MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { casRef, contentResourceHashes, decodeCasNode, encodeCasNode, parseCasRef, tryParseCasRef, plainCasTransferBodies, plainCasTransferBody, putBlobDag, readBlobDag, openBlobDagSync, streamDecodeCasPack, trustedCasNodeLinks } from '@chronolog/records'
import { FoldedTail } from './folded-tail.js'
import { keysChanged } from './layered-map.js'
import { isProposable, lawPolicyAt, holdsOrder, needsMore, setsMore, setsOrder, type FoldsOnto, AuthorityRegisters, domainFactKey, domainUsesAt, factsNamedIn, isJoined, AUTHORITY_DOMAIN, applyAuthorityEntry, epochReaderExpired, groupAdmits, mayRestore, guestLimitsOf, opensWrites, registryAt, createAuthorityEntry, type AuthoredEntry, deviceSubjectOf, isReadRefused, signHostRequest, isBindConfig, credentialOf, credentialNote, guestNameNote, laterSignedInGuest, signedInGuestOf, type BindRegister, type JoinAttestation, type AuthorityAssertion, type HostRequestAction, type SignedHostRequest, type SignedInGuest, type FinalitySegment, guestContentStanding, pageOpensTo, assertionOf, epochsByNumber, sealsAt, type WithdrawnRequest, type WithdrawnSealings, turnsPage } from './datalog-authority.js'
import type { LogSessionTrialsAccess, SessionTrials } from './log-session-trials.js'
import { SparedEntries } from './spared-entries.js'
import type { FollowedLine } from './release-lines.js'
import { bindingProgramHash, programBytes } from './named-bytes.js'
import { openEnds } from './authority-ends.js'
import { LogAuthorityView, type RulesPlace } from './log-authority-view.js'
import { BatchSource, bindingDerivations, contentOf, declaredContent, queryTopics, isDeterministicSandboxCode, ModulePrograms, type LogProgram, type ProgramQueryOptions } from './log-programs.js'
import type { BatchCalls } from './batch-calls.js'
import type { OwnContent } from './own-content.js'
import { isBatch, type BatchQuery, type TakeChanges } from './batch-config.js'
import type { BatchHeld } from '@chronolog/materializer/batch-program'
import { LogSessionStore, loadAfter } from './log-session-store.js'
import type { OwnReadingAccess } from './own-reading.js'
import { isSeatGroup } from './authority-seats.js'
import { SeatSecrets } from './seat-secrets.js'
import { signRight, type NamedRight } from './shown-rights.js'
import { personOf } from './authority-members.js'
import type { Path, Use } from '@chronolog/state-tree'
import type {
  DerivationAttestation,
  DerivationClaimIndex,
  DerivationTable,
  DerivationAnswer,
  ProgramBuilds,
  ProgramBuildClaim,
  SettledAnswer,
  WasmContinuationCompileOptions,
  DerivationStep,
  VerifyTally,
  MissingContent,
} from '@chronolog/materializer/derivation-table'
import { CostMeter, meteredHost, meteredSandbox, type SessionCostSnapshot } from './log-costs.js'
import { IDLE_CONTENT_LIMIT, IdlePrefetcher, contentRefsIn, deviceSavesData, pageVisible, storageFree, type IdleHandle, type IdleJob } from './idle-prefetch.js'
import { ContentProgressEmitter, ContentReadProgress, type ContentProgress } from './log-content-progress.js'
import { LogDemand, type DemandTarget } from './log-demand.js'
import { FoldRetries } from './fold-retries.js'

/** An entry's basis is the first of these its steps have (`factAttestation`). */
const NO_BINDINGS: ReadonlyMap<string, BindRegister> = new Map()
/** This build's standard programs, by content hash. */
const STANDARD_BY_HASH: ReadonlyMap<string, string> = new Map(Object.entries(STANDARD_PROGRAMS).map(([name, { ref }]) => [parseCasRef(ref), name]))
const FACT_BASIS_ORDER = ['overturned', 'pending', 'claimed', 'proven', 'verified'] as const

/** The step bases a kept fold may name. */
const STEP_BASES: ReadonlySet<string> = new Set(['executed', 'claimed', 'proven', 'verified', 'overturned', 'pending'])

/** An answer a kept fold's step used (`KeptFactSteps`). */
/** The fold's topics a read may be about besides those it is known to read, for the content read ahead of it. */
const READ_AHEAD_TOPICS = 64

/** The bindings behind `topics`: that of a topic's own name, or of its template's. */
function bindingsOf(topics: Iterable<string>, domain: string, bindings: ReadonlyMap<string, BindRegister>): BindRegister[] {
  const names = new Set([...topics].flatMap(topic => [topic, templateOf(topic, domain) ?? topic]))
  return names.size === 0 ? [] : [...bindings.values()].filter(b => b.topics.some(t => names.has(t)))
}

/** What an engine's bindings were last brought to (`DomainFoldEngine.broughtTo`). */
interface BroughtTo {
  readonly bindings: ReadonlyMap<string, BindRegister>
  readonly since: ReadonlyMap<string, number>
  readonly programs: ModulePrograms
  /** What each topic ran then. */
  readonly ran: SharedMap<string>
}

interface ReadSource {
  readonly label: string
  topicStates(): ReadonlyMap<string, unknown>
}
/** Where the nodes of a domain's states are on this device: those of a private one may name open content too. */
const partitionOf = ({ label }: Pick<ReadSource, 'label'>): 'public' | 'any' => label === 'public' ? 'public' : 'any'

interface KeptOutput { readonly drvHash: string; readonly basis: DerivationStep['basis']; readonly readsRoot: string; readonly outputRoot: string }

/** How a kept step's answer is known: run here (also once a contradicted claim was run), from a claim, or from a proof. */
function keptAnswerBasis(basis: DerivationStep['basis']): DerivationAnswer['basis'] {
  return basis === 'executed' || basis === 'overturned' ? 'executed' : basis === 'proven' ? 'proven' : 'claimed'
}

/** What a device gives a peer from its store alone (`LogSession.peerEarlier`): entries of a public domain, or the envelopes they came in. */
export interface PeerEarlier {
  readonly items: readonly NegentropyItem[]
  /** Entries as everybody gets them, by copy. */
  readonly held: ReadonlyMap<string, Uint8Array>
  /** Votes, by their copy. */
  readonly votes: ReadonlyMap<string, StoredLogEntry>
}

/** How what one entry folded to was obtained (`LogSession.factAttestation`). */
export interface FactAttestation {
  readonly factId: string
  readonly domain: string
  readonly basis: DerivationStep['basis']
  /** The signers of the claims its steps took or were contradicted in. */
  readonly claimers: readonly string[]
  /** The receipt of a proof one of its steps adopted. */
  readonly proofRef?: string
  readonly steps: readonly DerivationStep[]
}

import { previewsOf, readPreview, type LogPreview, type PreviewAttachment } from './log-previews.js'
import { assertDeriveOptions, captureLogDeriveOptions } from './log-derive-options.js'
import { forkStateDigest, type SessionBranchEngine } from './log-branch.js'
import { encodeLogWire } from './log-wire.js'
import type { NamedContent } from './named-content.js'
import type { BlobAsked, ProcessPrefetch } from './process-prefetch.js'
import { publicNames, type PublicName } from './public-name.js'
import type * as LogContentProbe from './log-content-probe.js'
import type { ContentToSend } from './log-content-probe.js'
import type { JointRequests } from './log-session-together.js'
import { casNodeNamed, CONTENT_TREE_FETCH_LIMITS, type ContentFetchLimits } from './content-limits.js'
import type { LogSessionBranchesAccess, SessionOpenBranchOptions } from './log-session-branches.js'
import type { DomainWithDrafts, DraftSays } from './log-drafts.js'
import {
  type LogSessionDerivationsAccess, type OwnDraft,
  ingestClaims,
  claimAllowed,
  claimedBy,
  ensureDerivations,
  ranAlready,
  verifyForRelease,
  MAX_PENDING_PASSES,
  once,
  stepsOf,
  type ActUntil,
  policyFor,
  strictest,
  sampled,
  type DerivationModule, commandsOf, commandTopics } from './log-session-derivations.js'
import { type LogSessionSyncAccess, publishOutbox, syncWithHostOnce } from './log-session-sync.js'
import { MAX_WITHDRAWN_SEALINGS } from './authority-relations.js'
import { SharedRequest } from './shared-request.js'
import { type LogSessionAuthorityAccess, foldWithoutWithdrawn, pullAuthorityNow, bootFirstPage, bootFromHost, selfAdmit } from './log-session-authority.js'
import type { LogSessionRecoveryAccess } from './log-session-recovery.js'
import type { AuthorityHistoryAccess } from './authority-history.js'
import type { FamilyEntry, FamilyImportResult, LogSessionFamilyAccess } from './log-session-family.js'
import { type GivenRoot, LISTED_AT_ONCE, MAX_ROOTS, VoteBook } from './vote-book.js'
import { laterSigners, type LogSigners, rootNamed, rootsList, showRoot, type ShownStep, signersOf, type WrongRoot } from './signed-root.js'
import { type RootAnswer, checkRoot } from '@chronolog/state-tree/signers'
import { needsLawProof, needsSources, logOf, seatOver, type AuthorityCheck } from './authority-sources.js'
import { readStatement } from './authority-relations.js'
import { isLawShown as lawShownIn, lawCommit, lawProofKey, shownId, type Law, type LawClaim, type LawPolicy, type LawProofCheckResult, type ShownRecord } from './laws.js'
import type { ShowRow, ShowRowsAccess, ShowRowsOptions, SignedState } from './show-rows.js'
import type { EarlyAccess, RemovalStands } from './early-word.js'
import type { BranchBase, PastReads } from './past-reads.js'
import type { SaidWithRows, SignedAuthority } from './seats-between-logs.js'
import { type BlobReference, contentRootOf } from './content-bytes.js'
import type * as LogSessionCheckpoints from './log-session-checkpoints.js'
import type { LogSessionCheckpointsAccess } from './log-session-checkpoints.js'
import { laterCode } from './later-code.js'
import type * as LogSessionAuthoring from './log-session-authoring.js'
import type {
  LogSessionAuthoringAccess,
  AuthoredWrite,
  WritingDate,
  authorCommand as AuthorCommandFn,
  openOwn as OpenOwnFn,
} from './log-session-authoring.js'
import { entriesNamed, type LogSessionReconcileAccess } from './log-session-reconcile.js'
import { type LogSessionPersistenceAccess, restore, syncFromStore, takeOutbox } from './log-session-persistence.js'
import { OutboxWriters, platformLocks } from './outbox-writers.js'
import { compareFolded, FOLD_SNAPSHOT_MIN_FACTS, itemOf, LIVE_KEEP_EVERY, type LogRow, LOG_FOLD_SNAPSHOT_FORMAT, foldDigest, positioned, positionOf, type FoldPlace, outcomeParts, earlierParts, OWN_BASE_EVERY, OWN_BASE_TAIL, partsNamed, readableFoldSnapshot, readEarlier, readOutcomes, type FoldAuthority, type FoldItem, type FoldSnapshotPart, type KeptFactSteps, type LogFoldSnapshot, type OwnBase } from './log-session-fold-snapshot.js'
import {
  type LogPrincipalIdentity,
  pseudonymHash,
  type OrderingKey,
  type GroupLockbox,
  sealGroupLockbox,
  openGroupLockbox,
  createPseudonym,
} from './log-session-identity.js'
import { familyAdmission, familyRootOf, isOpen, assertGenesis } from './log-session-genesis.js'
import type {
  DomainRecord,
  DomainPrivacy,
  LogChangeSource,
  DomainLogGenesis,
  BootCheckpoint,
  CheckpointParts,
  BootResponse,
  PullAfterResponse,
  TransferredCasNode,
  PutContentBody,
  PutContentRequest,
  RelayedSignal,
  AuthorityFactResult,
  AuthorityRefusal,
  EntryReceipt,
  LateChange,
  OwnChange,
  SubmitEntryResult,
  StartingEpochKey,
  RebindTopicResult,
  BatchBindRefused,
  BatchFinalState,
  BatchBoundBelow,
  BatchPayloadBound,
  BindTopicResult,
  LogSessionSnapshot,
  StateSnapshot,
  FoldedCut,
  DomainReadEvidence,
  CandidateOptions,
  CandidateSimulationOptions,
  CommandSimulation,
  DomainCandidate,
  FoldedCommand,
  DerivationEvidence,
  LogSessionOptions,
  ShownWithKeys,
  SessionSyncResult,
  SessionForkOptions,
  SessionForkResult,
  ForkBase,
  PendingOutboxItem,
  SettledCommand,
  FinalCut,
  SettledCommandRecord,
  InvalidLogEntry,
  ImportedCommand,
  PeerFactEvent,
  PeerIngestResult,
  LogMomentTarget,
  LogMomentSnapshot,
} from './log-session-types.js'
import {
  lockboxChunks,
  MAX_LOCKBOX_PRESENCE,
  LOG_BATCH_BYTES,
  checkEntrySize,
  LOG_SERVICE_CONTENT_BATCH_BYTES,
  LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES,
  errorMessage,
  isRefusal,
  noticeTag,
} from './log-session-wire-limits.js'
import { type EarlierVotes, type LogCheckpointBundle, baseOf, checkpointBaseRecord, unsigned, readCheckpointBaseRecord, sameCheckpointBase } from './log-session-checkpoint-format.js'
import type { ContentAnswer, LogReader, LogServiceApi } from './log-service-runtime.js'
import type { LogHost } from './log-hosts.js'
import { UnnamedContent } from './content-unnamed.js'
import type { LogEntrance, LogJoin } from './log-entrance.js'
import { standingOf, type LogStanding } from './authority-standing.js'
import type { LogHistoryRequest, LogHistoryExport } from './log-session-history.js'

/** So long after it folded or heard votes a session compares the roots that others signed with its own, and at most so many of a domain, the latest ones. */
const COMPARE_AFTER_MS = 1_000, MAX_COMPARED = 16
/** Of so many unknown domains at most this device remembers that it asked for their rules. */
const MOST_RULES_ASKED = 256
/** Where several write a topic, a voter waits so long past an entry's date before it names it: an earlier one may still be on its way. */
const SHARED_TOPIC_WAIT_MS = 300
/** How often work that needs a domain at rest lets writes go first. */
const DOMAIN_LOCK_YIELDS = 3
/** How often a fold still going on tells the page what it shows by now. */
const SHOW_RUN_MS = 100

/** No verifier: nothing is final from where it starts. */
const NO_VERIFIER: VerifierBinding = Object.freeze({ verifier: 'anchor-quorum', policy: 'none' })
/** Where a step has a domain go on, and the votes that decide up to there. */
interface EndSaid extends NamedEnd { readonly votes: readonly string[] }
const endsIn = (bindings: readonly FinalitySegment[]): readonly EndSaid[] => bindings.flatMap(({ from, goesOn }) => (goesOn === undefined ? [] : [{ throughMs: from - 1, ...goesOn }]))
const nameOfEnd = (instance: string, { throughMs, atMs, votes }: EndSaid): string => [instance, throughMs, atMs, ...votes].join('\0')
/** Those that go for any time: two can begin at once where a step goes on from where another did. */
const lasting = (bindings: readonly FinalitySegment[]): readonly FinalitySegment[] => bindings.filter((b, i) => bindings[i + 1]?.from !== b.from)
/** The bindings of the time that is over at `end`. */
const upTo = (bindings: readonly FinalitySegment[], { throughMs }: NamedEnd): readonly FinalitySegment[] => [...bindings.filter(b => b.from <= throughMs), { from: throughMs + 1, verifier: NO_VERIFIER, by: { step: NO_STEP } }]
const laterOf = (a: Settled | null, b: Settled | null): Settled | null =>
  a === null || b === null ? a ?? b : { throughMs: Math.max(a.throughMs, b.throughMs), of: fact => (fact.t <= a.throughMs ? a : b).of(fact) }
/** What stands while the votes that a step names are missing or don't reach the time it names: nothing after `settled` is decided. */
const openAfter = (settled: Settled | null, facts: readonly HeldFact[]): DomainDecisions => {
  const open: DomainDecisions = { decisions: new Map(), finalThroughMs: null, waitingOn: [] }
  return settled === null ? open : withSettled(open, settled, facts.filter(f => f.t <= settled.throughMs))
}
const refusedIn = ({ decisions }: DomainDecisions): ReadonlySet<string> => new Set([...decisions].flatMap(([id, d]) => (d === 'refused' ? [id] : [])))
/** The most certificates dated ahead of this device's clock it keeps until they are due. */
const MAX_FUTURE_CERTIFICATES = 256

/** A held entry at its place in the fold: by its author time and id, or, once settled on the `settled-sequence` lane, its rank. */
const NOBODY_VOTES: ReadonlySet<string> = new Set()

/** Where the fold after `base` begins. */
const placeAfter = (base: Pick<LogBase, 'positionMs' | 'log'> | undefined): FoldPlace | undefined => base && { at: base.positionMs, ms: base.log.chain?.atMs ?? Number.NEGATIVE_INFINITY }

/** What this device's late writes of one domain are tried on, in one pass over them: the state (null: not asked for yet), and those written again meanwhile that aren't on it. */
interface LateTrial { engine: DomainFoldEngine | null; readonly entries: LogEntry[] }
const rowOf = (entry: LogEntry): LogRow => ({ id: entry.id, entry, t: entry.head.at! })

/** How `#foldRows` folds. */
export interface FoldRowsOptions {
  /** The fold of the domain's own state: what each entry used is recorded, and what it came to before is taken over where it still stands (`FoldedTail`). */
  readonly live?: boolean
  readonly programs?: ModulePrograms | null
  readonly tried?: Set<string>
  /** What came of some of these elsewhere: taken over where it still stands. */
  readonly given?: ReadonlyMap<string, FoldedFact>
  /** The last entry the engine has; none: it is where the domain starts. */
  readonly after?: FoldItem | undefined
  /** An entry is folded in order: the engine holds exactly the rows up to it. */
  readonly committed?: (row: LogRow, folded: FoldedFact) => void
  /** An entry has its outcomes, in order or ahead of it (`DomainFoldEngine.ahead`). */
  readonly shown?: (row: LogRow, outcomes: readonly CommandOutcomeRecord[]) => void
  /** The last bindings are in place: entries under them may join from here on. */
  readonly last?: (t: number) => void
}

/** A domain's live fold while it goes on (docs/PARALLEL_FOLDS.md): entries join it without waiting for it. */
export interface LiveRun {
  readonly engine: DomainFoldEngine
  /** Every entry it holds or was given, in log order: the first `committed` are folded. */
  readonly items: FoldItem[]
  committed: number
  readonly authorityVersion: number
  readonly authorityIds: ReadonlySet<string>
  readonly withdrawn: ReadonlySet<string>
  readonly base: { readonly throughMs: number; readonly stateRoot: string } | undefined
  /** `#foldDrops` of its domain when it began: once that moved, nothing goes on from this run. */
  readonly drops: number
  readonly tried: Set<string>
  /** Readers see it as it goes (`#engines`); else the fold it replaces, until it has folded the last entry of that, `behind`, or is done. */
  visible: boolean
  readonly behind?: string
  /** The time of the bindings its last entries fold under, once in place: entries under the same may join. */
  boundAt: number | null
  /** It stopped for one that takes what it could not (`#makeWay`): who waits for an entry in it waits for that one. */
  halted?: boolean
  /** The folds joined to it, still going on. */
  readonly joined: Set<Promise<unknown>>
  /** How many of its entries are final. */
  readonly finalCount: number
  /** Who waits for an entry's outcomes. */
  readonly waiting: Map<string, (outcomes: readonly CommandOutcomeRecord[]) => void>
  /** Resolves when it is over, however it ended; `done` rejects when it broke. */
  readonly over: Promise<void>
  readonly done: Promise<void>
}
/** The entries a kept fold holds, and what it folded them under. */
export type FoldBasis = Pick<LiveRun, 'authorityVersion' | 'authorityIds' | 'withdrawn' | 'base'> & { readonly items: readonly FoldItem[] }
/** Read-ahead on a content fault of a fold: requests per fold, nodes per request, nodes per fault. */
const READ_AHEAD_WINDOWS = 256
const READ_AHEAD_REQUEST_NODES = 24
const READ_AHEAD_NODES = 64
/** A query that lacked nodes more often than this gets more and more with each request, and so many at most. */
const READ_AHEAD_LOOKUPS = 4
const READ_AHEAD_SCAN_NODES = 512
const LIVE_KEPT_COPIES = 8
/**
 * Older copies the live fold keeps beside those: one every LIVE_SPARSE_EVERY entries over the last
 * LIVE_SPARSE_SPAN (at most LIVE_SPARSE_SPAN / LIVE_SPARSE_EVERY = 8), so an entry dated up to that
 * far back folds again from at most LIVE_SPARSE_EVERY entries before it, not from the settled engine.
 * The spacing matches the dense copies' reach (LIVE_KEPT_COPIES × LIVE_KEEP_EVERY = 64): an entry just
 * behind them, as on a short page of ~130 entries, finds a sparse copy before it instead of folding
 * everything from the start. 16 copies in all.
 */
const LIVE_SPARSE_EVERY = 64
const LIVE_SPARSE_SPAN = 512

/** Whether the live fold keeps its copy at `count` once it holds `total` entries (`keptLiveCopies`). */
function sparseLiveCount(count: number, total: number): boolean {
  return count > 0 && count % LIVE_SPARSE_EVERY === 0 && count > total - LIVE_SPARSE_SPAN
}

/** The live fold's copies kept (ascending by count): the last LIVE_KEPT_COPIES, and the sparse older ones. */
function keptLiveCopies<T extends { readonly count: number }>(kept: readonly T[], total: number): T[] {
  const dense = kept.slice(-LIVE_KEPT_COPIES)
  const denseFrom = dense[0]?.count ?? Number.POSITIVE_INFINITY
  return [...kept.filter(k => k.count < denseFrom && sparseLiveCount(k.count, total)), ...dense]
}
/** Published checkpoints a domain keeps as starting points for reads of the past (the newest). */
const PAST_CHECKPOINTS = 8
export {
  type AuthorityChange,
  type DomainRecord,
  type LogSettings,
  type TopicOptions,
  type TopicSettings,
  type DomainPrivacy,
  type OrderingLane,
  type VerifierBinding,
  type ForkOriginMetadata,
  type LogChangeSource,
  type DomainLogGenesis,
  type CreateDomainLogOptions,
  type StoredLogEntry,
  type PeerFactEvent,
  type PeerIngestResult,
  type LogMoment,
  type LogMomentCost,
  type LogMomentPending,
  type LogMomentTarget,
  type LogMomentSnapshot,
  type BootRequest,
  type BootCheckpoint,
  type BootResponse,
  type SubmitEntryResult,
  type CopyStep,
  type CopyPage,
  type TransferredCasNode,
  type RelayedSignal,
  type LogServiceInfo,
  type OpenLogParams,
  type AuthorityFactResult,
  type RuleAsks,
  type StartingEpochKey,
  type RebindTopicResult,
  type BatchBindRefused,
  type BatchFinalState,
  type BatchBoundBelow,
  type BatchPayloadBound,
  type BindTopicResult,
  type LogSessionSnapshot,
  type StateSnapshot,
  type FoldedCut,
  type DomainReadEvidence,
  type CandidateState,
  type CandidateOptions,
  type CandidateProgram,
  type DomainCandidate,
  type FoldedCommand,
  type DerivationEvidence,
  type LogSessionOptions,
  type IdlePrefetchOptions,
  type VerificationPolicy,
  type VerifySetting,
  type SessionSyncResult,
  type SessionForkOptions,
  type SessionForkResult,
  type ForkBase,
  type SettledCommand,
  type FinalCut,
  type InvalidLogEntry,
  type ImportedCommand,
} from './log-session-types.js'
export {
  type LogPrincipalIdentity,
  type OrderingKey,
  createLogIdentity,
  deriveLogPrincipal,
  generateEpochKey,
  type GroupLockbox,
  sealGroupLockbox,
  openGroupLockbox,
  createPseudonym,
  pseudonymHash,
} from './log-session-identity.js'
export type { FamilyImportResult } from './log-session-family.js'
export {
  familyRootOf,
  familyAdmission,
  type GroupEpochSpec,
  groupEpoch,
  domainRecordOf,
  finalityOf,
  metadataHiddenAt,
  type PrivacySource,
} from './log-session-genesis.js'
export { genesisBytes, genesisLogId, isGenesisOf, readGenesis } from './genesis-parts.js'
export {
  DEFAULT_DOMAIN_PRIVACY,
  DEFAULT_FACT_FUEL,
  MAX_FACT_FUEL,
  GENESIS_POSITION,
  anchorBinding,
  domainLabel,
  domainsOf,
} from './domain-records.js'
export {
  MAX_LOCKBOX_PRESENCE,
  COPY_PAGE_ENTRIES,
  DEFAULT_INGRESS_WINDOW_MS,
  REQUEST_FRESHNESS_MS,
  PULL_PAGE_ENTRIES,
  BOOT_DELTA_ENTRIES,
  SUBMIT_BATCH_ENTRIES,
  LOG_BATCH_BYTES,
  LOG_SERVICE_CONTENT_BATCH_BYTES,
  LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES,
  LOG_CHANGED_SIGNAL,
  ENTRY_OFFER_SIGNAL,
  type EntryOffer,
  NOTICE_MAX_ENTRIES,
  NOTICE_TAG_HEX,
  lockboxTag,
  noticeTag,
  noticeForGuest,
  type LogChangeNotice,
  LOG_SERVICE_METHODS,
  type LogServiceMethod,
} from './log-session-wire-limits.js'
export {
  LOG_CHECKPOINT_FORMAT,
  type LogCheckpointBundle,
  type CheckpointHints,
  type LogCheckpointBase,
  encodeCheckpointBundle,
  checkpointPartsOf,
  decodeCheckpointBundle,
} from './log-session-checkpoint-format.js'
export { type LogSigners, type NamedRoot, rootNamed, type ShownEntry, type ShownStep, showRoot, type WrongRoot } from './signed-root.js'
export type {
  LogServiceApi,
  LogServiceOptions,
  LogAuthorityCache,
  CopySize,
} from './log-service-runtime.js'
export {
  createLog,
  buildLogGenesis,
  admitPrincipal,
  rotateGroupEpoch,
  removeDeviceAndRotateGroup,
  addGroupPseudonyms,
  } from './log-session-authority-commands.js'
export {
  LOG_HISTORY_MAX_ENTRIES,
  LOG_HISTORY_FORMAT,
  LOG_HISTORY_MAX_FACTS,
  type LogHistoryRequest,
  type LogHistoryRun,
  type LogHistoryFact,
  type LogHistoryExport,
  type VerifiedLogEntry,
  type VerifiedLogFact,
  type VerifiedLogHistory,
  verifyLogHistory,
} from './log-session-history.js'
export type { ContentFetchLimits } from './content-fetch.js'

/** Simulations, branches and forks: loaded with the first. */
const branches = () => import('./log-session-branches.js')
const recovery = () => import('./log-session-recovery.js')
/** The authority's history before the state this device started from: loaded with the first need for it. */
const authorityHistory = () => import('./authority-history.js')
type KeepBundle = (domain: string, bytes: Uint8Array) => Promise<NonNullable<LogCheckpoint['bundle']>>
/** Making batches and voting on them: loaded with an ordering key. */
const ordering = () => import('./log-session-ordering.js')
/** Entries of keys without a right: loaded with the first program that decides itself what a key may do. */
const trials = () => import('./log-session-trials.js')
/** Whether what an entry names is neither here nor at the service: a mistake of who made it, and no wait helps. */
const namesNothing = (err: unknown): boolean => /^CONTENT_(?:MISSING|NOT_PUBLIC|UNAVAILABLE|INVALID)\b/u.test(errorMessage(err))
/** What stands beside a topic that somebody introduced, as a binding of the log's authority says it: programs are made of those. */
function bindingOfOwn({ programHash, program, revision }: Pick<OwnTopic, 'programHash' | 'program' | 'revision'>, domain: string): BindRegister {
  const { interpreterHash, ...named } = program as KeptProgram
  return { topics: [], domain, ...named, interpreterRef: `cas:sha256-${interpreterHash}`, initialState: null, programHash, revision, boundMs: [], sinceMs: 0 }
}
/** Who may give a topic a reducer: loaded with the first `setReducer`. A device that can't load it stops there and goes on later: that says nothing of the entry. */
const introduced = laterCode(() => import('./introduced-topics.js'))
const decidesReducer: TopicIntroducer['decide'] = async asked => {
  const { decide } = introduced.now ?? await introduced().catch(() => { throw new FoldInterruptedError({ reason: 'host-fault', detail: 'INTRODUCED_TOPICS_NOT_LOADED' }) })
  return decide(asked)
}
/** What goes between logs: loaded with the first. */
const family = () => import('./log-session-family.js')
/** Authoring and publishing entries: loaded beside the opening of a session (`LogSession.open`), then called synchronously. */
const authoring = laterCode<typeof LogSessionAuthoring>(() => import('./log-session-authoring.js'))
/** Content publication probing: loaded with it. */
const contentProbe = laterCode<typeof LogContentProbe>(() => import('./log-content-probe.js'))
/** Checkpoint export and installation: loaded with the first checkpoint operation. */
const checkpoints = laterCode<typeof LogSessionCheckpoints>(() => import('./log-session-checkpoints.js'))
const MAX_INVALID_ENTRY_DIAGNOSTICS = 64
/** What every entry point of a closed `LogSession` throws (`LogSession.close`). */
const sessionClosed = (): Error => Object.assign(new Error('SESSION_CLOSED'), { code: 'SESSION_CLOSED' })
type SessionModules = NonNullable<LogSessionOptions['modules']>
const LOG_SESSION_OPTIONS = optionKeys<LogSessionOptions>()([
  'residentTopics', 'topicAffinity', 'logId', 'identity', 'orderingKey', 'gatherMs', 'validates', 'engine', 'tagsFrom', 'host', 'genesis', 'begins', 'programs', 'initialBindings', 'now', 'after', 'computePool', 'finalityJets', 'modules', 'onBindings', 'store', 'signing', 'idlePrefetch',
])
const SESSION_MODULES_OPTIONS = optionKeys<SessionModules>()(['cas', 'sandbox', 'maxMemoryBytes', 'derive'])

/** Idle prefetch of recent content: the latest entries of a fold batch, the references of each, those kept per topic, and the topics. */
const IDLE_RECENT_FACTS = 8
const IDLE_REFS_PER_FACT = 8
const IDLE_REFS_PER_TOPIC = 16
const IDLE_TOPICS = 64
const CAS_REF_HEX = /^cas:sha256-([0-9a-f]{64})$/u
const CAS_HEX = /^[0-9a-f]{64}$/u
/** Hashes per ask of a fallback content source (a peer's `node-want` takes 64). */
const CONTENT_SOURCE_HASHES = 64

/** Refuse `LogSession` options with a key they do not know (`OPTION_UNKNOWN:<key>`), at each level. */
function assertLogSessionOptions(options: LogSessionOptions): void {
  assertKnownOptions(options, LOG_SESSION_OPTIONS, 'LogSession')
  assertKnownOptions(options.modules, SESSION_MODULES_OPTIONS, 'LogSession modules')
  assertDeriveOptions(options.modules?.derive, 'LogSession modules.derive')
}

/** Whether two JSON values are the same (canonical CBOR; absent reads as `null`), as the authority compares initial states. */
const sameJsonValue = (a: unknown, b: unknown): boolean => bytesToHex(encodeKernelCbor(a ?? null)) === bytesToHex(encodeKernelCbor(b ?? null))
/** Lockboxes from links kept while their epoch is not on this device's authority yet. */
const MAX_HELD_PEER_LOCKBOXES = 256

/** So long after its date a write that waited here is taken for one that may be late by now: what the voters said is read before it goes out. One from before this device was last away is so once the voters may have closed past it. */
const STALE_MS = 10_000
/** Dates remembered of when this device came to know of an entry, for each domain: more than any voter leaves open for long. */
const MAX_KNOWN_SINCE = 8_192
/** Copies whose sending is remembered: what a voter says about its clock comes a moment later. */
const MAX_SENT_TIMES = 256
/** By so much a write that comes too late for no known reason is dated ahead first; twice that the next time. */
const MIN_MARGIN_MS = 1_000
/** The service's clock as its first answer tells it is off by what the answer took: only one further away than this says something about the clock here. */
const FAR_CLOCK_MS = 5_000
/** Entries remembered that somebody waits for. */
/** How long after a deadline a device waits for the voters to close it, before it asks them. */
const DEADLINE_PATIENCE_MS = 2_000
/** What nobody has closed yet a device asks for again at least this often. */
const ASK_AGAIN_MAX_MS = 600_000
const MAX_ASKED = 256
/** Shorter runs say little about how fast this device computes: most of their time is taken by what comes before them. */
const SPEED_RUN_MS = 200
/** The longest a timer can wait. */
/** How long a checkpoint that would replace a domain's base waits for this device's own writes behind its cut (`settleOwnWrites`). */
const OWN_WRITES_WAIT_MS = 60_000
/** Newer writes of this device a late one is tried against (`#undoesNewer`) before all of them move with it: with more, they do untried. */
const MAX_LATE_CHECKS = 256
const NO_IDS: ReadonlySet<string> = new Set()
const NO_TIMES: ReadonlySet<number> = new Set()
/** Whether an entry says what its author's run found. */
const claimed = ({ notes }: LogEntry): boolean => notes.some(({ relation }) => relation === 'claim')

/** What `setReducer` takes: the program as `bindTopic` does, and whose the topic is. Without a `module` the program stays. */
export interface SetReducerParams extends Partial<Pick<BindTopicParams, 'module' | 'exportName' | 'imports' | 'builtins' | 'config' | 'interpreter'>>, Pick<SetReducerInput, 'state' | 'sealed' | 'owner' | 'below'> {
  readonly topic: string
}

/** What `bindTopic` and `bindTopics` take for each topic. */
export interface BindTopicParams {
  /**
   * The topic, or several of one domain that run one program and are bound together. `account/*` stands for every
   * topic of that name: a command that `config.instanceCommands` lists makes one.
   */
  readonly topic: string | readonly string[]
  readonly module: string
  readonly exportName?: string
  readonly imports?: Readonly<Record<string, string>>
  readonly builtins?: Readonly<Record<string, string>>
  readonly initialState?: unknown
  /** The program's `ctx.config`: a JSON value signed into the binding and part of its program hash. */
  readonly config?: unknown
  /** The 'interpreter' registry name it runs under; default `DEFAULT_INTERPRETER`. */
  readonly interpreter?: string
  /**
   * The release line it follows (docs/SHOWN.md §3), and which release this is. Left out of a rebind, it stays the same with the same module, and
   * with another one the binding follows none any more.
   */
  readonly follows?: Omit<FollowedLine, 'withdrawn'> | null
  /** Laws that the bound program must be shown to keep (`AuthorityRegisters.shown`). */
  readonly laws?: readonly string[]
  /** Who is asked about it and signs it, where the log guards the topic (docs/APPROVALS.md). */
  readonly approved?: Approver
}

function assertBindConfig(params: { readonly config?: unknown }): void {
  if (params.config !== undefined && params.config !== null && !isBindConfig(params.config)) {
    throw Object.assign(new Error('BIND_CONFIG_INVALID'), { code: 'BIND_CONFIG_INVALID' })
  }
}

/** The content a binding declares (its module, imports, config and initial state). */
function bindContent(params: Omit<BindTopicParams, 'topic'>): readonly string[] {
  return contentResourceHashes([params.module, params.imports ?? {}, params.config ?? null, params.initialState ?? null])
}

/** How long the links wait for a change that a service is being asked about. Longer, and those who sign may have closed its date by then where others write. */
const LINKS_WAIT_MS = 1_000

/** A change made here that this device has nothing more to do with. */
const doneWith = ({ mine: _, unsent: __, ...kept }: KeptEntry): KeptEntry => kept
const receiptOf = ({ id, copy, at }: StoredLogEntry): EntryReceipt => ({ id, copy, at })

export interface SubmitAuthorityOptions {
  readonly lockboxes?: readonly GroupLockbox[]
  /** Author it at this time instead of now (an admission that must hold from a time on); behind a closed window it is refused as late. */
  readonly authorTimeMs?: number
  readonly epochKeys?: readonly StartingEpochKey[]
  /** What it shows of a log this one goes by (docs/SHOWN.md §1). */
  readonly shown?: ShownWithKeys
  /** The change made here that this one says again, since it came too late (`LogSession.lateChanges`). */
  readonly insteadOf?: string
  /** Others whose keys this device holds and who sign it, too: a keyring it lets in. */
  readonly along?: readonly LogPrincipalIdentity[]
  /** Who is asked about it and signs it, where the log lets it change only so (docs/APPROVALS.md). */
  readonly approved?: Approver
}

/** What `params` binds, as a binding lists it. */
const namesOf = (params: Pick<BindTopicParams, 'topic'>): readonly string[] => typeof params.topic === 'string' ? [params.topic] : [...new Set(params.topic)].sort()

export const withApproval = ({ approved }: Pick<BindTopicParams, 'approved'>): SubmitAuthorityOptions | undefined => (approved === undefined ? undefined : { approved })

type BindAssertion = Extract<AuthorityAssertion, { readonly relation: 'bind' | 'rebind' }>
/** `res`, with what to propose for the same change where a rule asks for the agreement of others (the epochs of keys follow once it applies). */
const orProposed = (res: AuthorityFactResult, asked: readonly AuthorityAssertion[]): AuthorityFactResult => (!res.ok && res.code === 'AUTHORITY_RULE_ASKS' ? { ...res, assertions: asked.filter(isProposable) } : res)
function bindAssertion(params: BindTopicParams): Extract<AuthorityAssertion, { readonly relation: 'bind' }> {
  return {
    relation: 'bind',
    topics: namesOf(params),
    module: params.module,
    exportName: params.exportName ?? 'default',
    imports: params.imports ?? {},
    builtins: params.builtins ?? {},
    initialState: params.initialState ?? null,
    ...(params.config === undefined || params.config === null ? {} : { config: params.config }),
    interpreter: params.interpreter ?? DEFAULT_INTERPRETER,
    ...(params.follows ? { follows: params.follows } : {}),
    ...(params.laws && params.laws.length > 0 ? { laws: [...new Set(params.laws)].sort() } : {}),
  }
}

/** What a voter may list (`#votable`): the entry, or what is seen of one that this device can't open. */
interface Votable { readonly copy: string; readonly t: number; readonly last: number; readonly at: number | null; readonly entry: LogEntry | SealedCopy }
/** The policy a device votes under, and until when: +Infinity while it is a signer. */
interface Voting { readonly policy: ResolvedSettlement; readonly until: number }
interface VotingDuty extends Voting { readonly domain: string }

/** The entries of one request of the own reading (`checkBases`). */
const OWN_READING_ENTRIES = 256

/** Entries folded without a pause. */
const FOLD_PIECE = 32
/** The clock of the machine, whatever a test puts in its place. */
const later = setTimeout

/** What `engine` made of an entry, or null while it holds none of it. */
const outcomesIn = (engine: DomainFoldEngine, factId: string): readonly CommandOutcomeRecord[] | null => {
  const out: CommandOutcomeRecord[] = []
  for (let i = 0, one; (one = engine.getOutcome(factId, i)) !== undefined; i++) out.push(one)
  return out.length > 0 ? out : null
}
const NOTHING_FOLDED: Omit<FoldedCut, 'engine'> = { settled: [], settledCount: 0, provisional: [], decided: null }

/** How long an answer over a link is waited for before a key is asked for again. */
const KEYS_WAIT_MS = 5_000

/** What a pack brought (`#tryFetchPackInto`). */
interface PackFetched {
  readonly complete: boolean
  readonly fetchedCount: number
  readonly allHashes: readonly string[]
  readonly frontier: readonly string[]
}
/** Nodes of a pack that came and are stored: of how many bytes were new here, and what each holds and links. */
interface PackArrived { readonly newBytes: number; readonly nodes: readonly { readonly hash: string; readonly size: number; readonly links: readonly string[] }[] }
/** A pack on its way into `cas`. */
interface PackComing { readonly cas: ContentAddressedStore; readonly host: LogServiceApi; readonly request: SharedRequest<PackFetched | null, PackArrived> }
/** What a run computed, where it says so. */
function fuelRun({ usage, output }: SettledAnswer & { readonly output?: JsonValue }): number | undefined {
  const used = usage ?? (output as { readonly usage?: UsageVector } | null)?.usage
  return used === undefined ? undefined : computingFuel(meteredUsage(used), DEFAULT_COST_SCHEDULE)
}
/** How long changes to a fold are gathered before it is saved. */
const SAVE_FOLD_MS = 1_000
/** Packs that one read has under way at once: connections to a host over HTTP/1 are few, and other reads need theirs. */
const PACKS_AT_ONCE = 3

/** How `LogSession` fetches the nodes under some hashes. */
interface NodeFetchOptions {
  readonly onBytes?: (bytes: number) => void
  readonly signal?: AbortSignal
  /** Once it aborts, the requests in flight end and no other is sent (`IdlePrefetcher.preempt`). */
  readonly yielded?: AbortSignal
  readonly links?: false
  readonly closure?: false | 'adaptive'
  /** Idle prefetch's own: no demand read, so it does not preempt idle prefetch. */
  readonly idle?: true
  /** Priority of the idle prefetch job: `active`/`explicit` jobs use bounded parallelism. */
  readonly idlePriority?: 'active' | 'explicit' | 'advice' | 'image' | 'programs' | 'content'
  /** Best-effort batch (e.g. read-ahead): store every available node without throwing on unavailable neighbours. */
  readonly bestEffort?: true
  /** Cap a single closure fetch to this many encoded bytes and stop after one round (cold SQLite root fault). */
  readonly maxBytes?: number
}

export class LogSession {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  /** The key this session signs batches and committee votes with (`LogSessionOptions.orderingKey`); null when it orders nothing. */
  readonly orderingKey: OrderingKey | null
  /** The service this session syncs with. */
  get host(): LogServiceApi | null {
    return this.#at.api
  }

  /** The host in use, and what this device knows of it. */
  #at: AtHost
  /** The host the log was opened at. */
  readonly #firstHost: LogServiceApi | null

  /** What a host is to this session, which counts what it costs (`costs()`). */
  readonly #metered = (host: LogServiceApi): LogServiceApi => meteredHost(host, this.#costs, request => {
    if (request !== undefined && this.#idleRequests.has(request)) return undefined
    this.#demandReads++
    this.#idle?.preempt()
    return () => { if (--this.#demandReads === 0) this.#idle?.poke() }
  })

  /** The addresses of the hosts that keep all of the log, in the order its authority lists them (`hosts`); none where it has only the one it was opened at. */
  get hosts(): readonly string[] {
    return (this.#authorityView?.latest().registers.hosts ?? []).flatMap(h => (h.keeps === 'all' ? [h.address] : []))
  }

  /**
   * Go on at another host that keeps the log. What this device knows of the one before doesn't hold there: with the next boot it
   * compares all that it has with what that host has, in one request, and each gets what it lacks (`meetHost`).
   */
  useHost(host: LogServiceApi): void {
    this.#assertOpen()
    this.#at.leave()
    this.#at = new AtHost(this.#metered(host), true, () => this.#hostWatch)
    this.#outside = null
    this.#entrance = null
  }

  /** Go no further with the host in use, which keeps silent: what waits for it fails. */
  leaveHost(): void { this.#at.leave() }

  #hostWatch: HostWatch | null = null
  /** Tell `watch` of calls that wait long. What takes this device's copy to another host is loaded now: the one that keeps silent then may be the one it comes from. */
  watchHost(watch: HostWatch): void {
    this.#hostWatch = watch
    this.#at.watched()
    void recovery()
  }

  /** `ServiceCursor.host` of what is read now. */
  get #otherHost(): { readonly host?: string } {
    const url = this.host?.url
    return url === undefined || url === this.#firstHost?.url ? {} : { host: url }
  }
  /** What this session paid since it opened (`costs()`). */
  readonly #costs = new CostMeter()
  /** Idle prefetch (docs/LAZY_MEMORY.md#idle-prefetch); null when off or without a host or a store for content. */
  readonly #idle: IdlePrefetcher | null = null
  /** Whether what nobody waits for is to be left for another time. */
  readonly #savesData: () => boolean = deviceSavesData
  /** The bytes that the device has room for, or undefined where it doesn't say. */
  readonly #storageFree: () => Promise<number | undefined> = storageFree
  /** Content requests in flight that someone waits on (not idle prefetch's own). */
  #demandReads = 0
  #foreground = 0

  get foregroundBusy(): boolean {
    return this.#foreground > 0 || this.#demandReads > 0 || this.#folding.size > 0
  }

  async #requested<T>(work: () => Promise<T>): Promise<T> {
    this.#foreground++
    this.#idle?.preempt('speculative', 'finish')
    try { return await work() } finally { if (--this.#foreground === 0) this.#idle?.poke() }
  }
  /** The request options of idle prefetch's own content requests. */
  readonly #idleRequests = new WeakSet<object>()
  /** Content the latest entries of each public topic name, newest last (`prefetch({ topic })`). */
  readonly #recentContent = new Map<string, string[]>()
  /** Roots a claimed answer of each topic resumes from next, with advice (`prefetch({ topic })`). */
  readonly #recentAdvice = new Map<string, { readonly hotPages: string; readonly table: DerivationTable }>()
  readonly #contentProgress = new ContentProgressEmitter()

  /**
   * What this device's user needs now: leases that observe or act on domains and topics
   * (`demand.observe({ topic })`, `lease.act()`, `demand.verify(target)`). Acting runs the steps the
   * target rests on that wait for a claim now, and later ones as they fold.
   */
  readonly demand: LogDemand = new LogDemand({
    domainOf: target => {
      const named = target.topic ?? target.domain, domain = target.factId !== undefined ? this.#domainOfFact(target.factId) : named === undefined ? undefined : this.domainOf(named)
      const nowhere = target.topic !== undefined && this.readRules && !this.hasTopic(target.topic)
      if (domain === undefined || nowhere || (target.domain !== undefined && this.domainOf(target.domain) !== domain) || !this.#domainSpecs.has(domain)) {
        throw new Error(`DEMAND_UNKNOWN_TARGET:${target.factId ?? target.topic ?? target.domain ?? ''}`)
      }
      return domain
    },
    acted: (domain, topic) => this.#withDomainLock(domain, async () => {
      const hashes = new Set<string>()
      for (const table of this.#derivationTables.get(domain) ?? []) {
        if (!table.hasPending || (topic !== undefined && !this.#tableAnswers(table, domain, topic))) continue
        for (const h of table.pending()) hashes.add(h)
      }
      if (hashes.size > 0) await this.#resolvePendingNow(domain, [...hashes])
      // What the target rests on besides, as for a write here
      await this.#actOnPending(domain, topic === undefined ? undefined : this.#untilFolded(domain, [topic]))
    }),
    verify: target => this.verify(target),
    checkProof: target => this.checkProofs(target),
  })

  /** Hold the entry `factId`, if this device's store has it from before its own base (`holdEarlier`). */
  async holdFact(factId: string): Promise<void> {
    for (const domain of [...this.#startedOwn.keys()]) {
      if (this.#domainOfFact(factId) !== undefined) return
      await this.holdEarlier(domain)
    }
  }

  /** The domain holding an entry this device knows (`undefined`: none). */
  #domainOfFact(factId: string): string | undefined {
    for (const [domain, facts] of this.#entries.known) if (facts.has(factId)) return domain
    return undefined
  }

  /**
   * The steps behind an entry to verify or check: an entry kept folded from before a reopen is folded
   * again first (its domain from its base), so its answers are held here to run.
   */
  async #foldedStepsOf(factId: string): Promise<{ readonly domain: string; readonly steps: Map<string, DerivationTable> }> {
    await this.holdFact(factId)
    const domain = this.#domainOfFact(factId)
    if (domain === undefined) throw new Error(`DEMAND_UNKNOWN_TARGET:${factId}`)
    if (!this.#foldedHere.has(factId) && this.#keptSteps.has(factId)) {
      await this.#withDomainLock(domain, async () => {
        this.#dropFolds(domain)
        await this.#rebuildDomainEngineNow(domain)
      })
    }
    return this.#stepsOf(factId)!
  }

  /** Per entry folded here, the requests its fold used, and the table answering each. */
  readonly #factSteps = new Map<string, Map<string, DerivationTable>>()

  /** The steps behind one entry: its recorded uses, and what is pending for it now. */
  #stepsOf(factId: string): { readonly domain: string; readonly steps: Map<string, DerivationTable> } | undefined {
    const domain = this.#domainOfFact(factId)
    if (domain === undefined) return undefined
    const steps = new Map(this.#factSteps.get(factId) ?? [])
    for (const table of this.#derivationTables.get(domain) ?? []) {
      if (table.hasPending) for (const k of table.pendingFor(factId)) steps.set(k, table)
    }
    return { domain, steps }
  }
  readonly #now: () => number
  /**
   * The privacy in force for `domain` at author time `position`: the rules' register
   * (the genesis seeds it), or the domain's record while the authority is not read yet.
   */
  privacyAt(domain: string, position: number): DomainPrivacy | undefined {
    return this.#authorityView?.privacyAt(domain, position) ?? this.#specOf(domain)?.privacy
  }

  readonly #genesis: DomainLogGenesis
  readonly #domainSpecs = new Map<string, DomainRecord>()
  readonly #engines = new Map<string, DomainFoldEngine>()
  /** Each domain's settled prefix, applied once: a sync applies only the records it added. `withdrawn`: the withdrawals it was folded under. */
  readonly #settledEngines = new Map<string, { readonly engine: DomainFoldEngine; applied: number; readonly withdrawn: ReadonlySet<string> }>()
  readonly #initialBindings: Array<{ domain: string; topic: string; programHash: string; initialState: unknown }> = []
  readonly #programs = new Map<string, DomainProgram>()
  readonly #groupKeys = new Map<string, Map<string, Uint8Array>>() // group -> epoch -> key
  /** What this device shows its person's rights with, and hands on to their other devices. */
  readonly seatSecrets: SeatSecrets
  /** The keys of this log's people, by their ids. */
  readonly keys: LogKeys
  readonly #pseudonymSeeds = new Map<string, Uint8Array>() // `${group}@${epoch}` -> this member's pseudonym seed
  /** Execution claims in the entries this session knows, by derivation (`chronolog:derive`). */
  #derivationClaims: DerivationClaimIndex | null = null
  /** Claim-carrying entries indexed by factId so replica claim filtering can verify guest credentials and withdrawals. */
  readonly #claimFacts = new Map<string, { readonly domain: string; readonly entry: LogEntry; readonly timeMs: number }>()
  /** Entries seen before the derivation module loaded (`#ensureDerivations` indexes them then). */
  #claimBacklog: { readonly entry: LogEntry; readonly label: string }[] | null = null
  #derivations: DerivationModule | null = null

  // The first missing execution result can bring its siblings with it. Bound this
  // index to recent public evidence and never traverse process-memory trees.
  readonly #claimGroups = new Map<string, readonly string[]>()

  /** `sealed`: of a private `domain`, where claimers say that copies lie. */
  async #fetchClaimNodes(domain: string, hashes: readonly string[], sealed: readonly (readonly [string, string])[] = []): Promise<void> {
    if (sealed.length > 0) return this.#states.openClaimed(domain, sealed)
    const isPublic = domainLabel(this.#domainSpecs.get(domain)) === 'public'
    const group = hashes.length > 0 && hashes.length < 24 ? this.#claimGroups.get(hashes[0]!) : undefined
    if (group && hashes.every(h => group.includes(h))) {
      const batch = [...new Set([...hashes, ...group])].slice(0, 24)
      if (batch.length > hashes.length) {
        try { await this.fetchContent(batch, undefined, { links: false, isPublic }); return }
        catch { /* An absent sibling must not block a required node. */ }
      }
    }
    await this.fetchContent(hashes, undefined, { links: false, isPublic })
  }

  /** What a run in `domain` lacks: the run waits for it. What nobody gives, or the service may not be asked for, its fold asks for once more. */
  async #fetchForRun(cas: ContentAddressedStore, domain: string, missing: MissingContent, signal?: AbortSignal): Promise<void> {
    const isPublic = domainLabel(this.#domainSpecs.get(domain)) === 'public', hashes = 'tree' in missing ? [missing.tree] : missing.nodes
    // The run may be a trial's, which may have the name from a private domain
    if (isPublic) await this.#states.refuseForeign(hashes)
    await this.#fetchContentInto(cas, hashes, { isPublic, ...('tree' in missing ? {} : { links: false }), ...(signal === undefined ? {} : { signal }) })
  }

  /** Brings single nodes that a live run of `topic` lacks here (`openLiveTopic`), by the rules for a step of the log. */
  async fetchForTopic(topic: string, nodes: readonly string[]): Promise<void> {
    const cas = this.#modulePrograms?.options.cas
    if (cas !== undefined) await this.#fetchForRun(cas, this.domainOf(topic), { nodes })
  }

  /** Index an entry's execution claims (kept until the derivation module loads). */
  #ingestClaims(domain: string, entry: LogEntry): void {
    ingestClaims(this.#derivationAccess, domain, entry)
    if (claimed(entry)) this.#retries.lift(domain)
    const group = domainLabel(this.#domainSpecs.get(domain)) === 'public' ? resultRoots([entry]) : []
    if (group.length > 2) {
      for (const hash of group) this.#claimGroups.set(hash, group)
      while (this.#claimGroups.size > 1024) this.#claimGroups.delete(this.#claimGroups.keys().next().value!)
    }
    // A claim for a step left pending here: the domain folds again from the entry that waits on it
    const drvHashes = claimsIn(entry).map(claim => claim.derivationHash)
    if (drvHashes.length === 0) return
    for (const [domain, tables] of this.#derivationTables) {
      for (const table of tables) {
        if (!table.hasPending) continue
        if (drvHashes.flatMap(h => table.forgetPending(h)).length > 0) {
          void this.#rebuildDomainEngine(domain).then(() => this.#notifyChange([domain]), () => {})
        }
      }
    }
  }

  /** The program each derivation table answers for (one per domain and program: topics bound alike share it). */
  readonly #tablePrograms = new WeakMap<object, string>()

  /** Whether a derivation table answers for `topic`: it is bound to its program. */
  #tableAnswers(table: object, domain: string, topic: string): boolean {
    const hash = this.#tablePrograms.get(table)
    return hash !== undefined && this.#engines.get(domain)?.getBinding(topic) === hash
  }

  /** The topics of `domain` a derivation table answers for: those bound to its program. */
  #tableTopics(table: object, domain: string): readonly string[] {
    const hash = this.#tablePrograms.get(table)
    const bound = this.#engines.get(domain)?.topicPrograms()
    return hash === undefined || bound === undefined ? [] : [...bound].flatMap(([topic, h]) => h === hash ? [topic] : [])
  }

  /** Builds this device made (build key to the stored program), kept in its store. */
  readonly #ownBuilds = new Map<string, string>()
  /** The build a run's pinned packages named for a key (`ProgramBuilds.find`), to compare one made here with. */
  readonly #pinnedBuilds = new Map<string, string>()

  /**
   * The builds (`ProgramBuilds`, keyed by `buildKey`) a run for `topic` of `domain` takes instead
   * of compiling: a side module's `dlopen`, a main or job program, a sliced run's `io` build, a
   * pip-installed extension.
   *  - `find`: this device's own build, else, under `trust`, the program that enough trusted
   *    signers (`threshold`, `derivation_deciders`) claimed alike; claims that disagree are not
   *    taken. The verification policy (`modules.derive.verify`, as for a checkpoint: lazy unless
   *    set) picks claimed builds to compile anyway.
   *  - `built`: keep a build made here (local store), report a claim it contradicts
   *    (`derivationEvidence`, `overturn`), and claim it on a public domain with the next runs that
   *    this device claims there (`OwedClaims`).
   *  - `claims`: who claimed which build of a key (signers allowed to claim, trusted or not), one
   *    entry per signer and build at its earliest claim, earliest first.
   * The caller checks what it takes against the key (`isContinuationBuildOf`).
   */
  async programBuilds(topic: string): Promise<ProgramBuilds> {
    await this.#ensureDerivations()
    const domain = this.domainOf(topic)
    return this.#buildsFor(domain, [topic, templateOf(topic, domain) ?? topic])
  }

  /**
   * The continuation program `compileWasmContinuation(source, compile)` gives, taken from
   * `programBuilds` when it holds it (fetched from the log as needed and checked) and compiled,
   * kept and claimed otherwise. `compiled` says which.
   */
  async buildContinuation(topic: string, source: Uint8Array, compile: WasmContinuationCompileOptions) {
    const cas = this.#modulePrograms?.options.cas
    if (cas === undefined) throw new Error('SESSION_NO_MODULE_STORE')
    const partition = domainLabel(this.#specOf(this.domainOf(topic))) === 'public' ? 'public' as const : 'private' as const
    const builds = await this.programBuilds(topic)
    return this.#derivations!.buildContinuationProgram({ cas, partition, source, compile, builds, fetch: async hashes => { await this.fetchContent(hashes) } })
  }

  /** `names`: what a binding names. The strictest check asked for any of them holds. */
  #buildsFor(domain: string, names: readonly string[]): ProgramBuilds {
    const topic = names[0]!
    return {
      find: (key, pinned) => {
        const own = this.#ownBuilds.get(key)
        if (own !== undefined) return own.slice('cas:sha256-'.length)
        // A pinned build is vouched for by the run's pin, on an executing replica too; a claimed one
        // only under `trust`. The verification policy may have this device build either again.
        if (pinned !== undefined) this.#pinnedBuilds.set(key, pinned)
        const claimed = pinned ?? this.#claimedBuild(key)?.outputRoot
        if (claimed === undefined) return undefined
        const policy = strictest(names.map(name => policyFor(this.#deriveOptions?.verify, domain, name, 'checkpoint')))
        const seed = typeof policy === 'object' ? policy.seed ?? this.identity.publicKeyHex : ''
        if (policy === 'always' || (typeof policy === 'object' && sampled(seed, key, policy.sample))) return undefined
        return tryParseCasRef(claimed) ?? claimed
      },
      built: (key, programRef, format) => {
        const pinned = this.#pinnedBuilds.get(key)
        const claimed = this.#claimedBuild(key)
        if (pinned !== undefined && pinned !== programRef) {
          this.#derivationEvidence.push({ kind: 'overturn', domain, topic, drvHash: key, claimedOutputRoot: pinned, executedOutputRoot: programRef, claimers: [], pinned: true })
        }
        if (claimed !== null && claimed.outputRoot !== programRef) {
          this.#derivationEvidence.push({ kind: 'overturn', domain, topic, drvHash: key, claimedOutputRoot: claimed.outputRoot, executedOutputRoot: programRef, claimers: claimed.claimers })
        }
        this.#ownBuilds.set(key, programRef)
        // The next page takes it from the store alone, so it has to be there. A failed write is said there
        const keep = (): void => { if (this.#closing === null) this.#store?.putBuild(key, programRef) }, cas = this.#modulePrograms!.options.cas
        if (cas.storing) void cas.stored([parseCasRef(programRef)]).then(kept => { if (kept) keep() })
        else keep()
        if (domainLabel(this.#specOf(domain)) === 'public') this.#owed.built(key, { domain, programRef, format })
      },
      own: key => this.#ownBuilds.get(key)?.slice('cas:sha256-'.length),
      keep: (key, programRef) => {
        this.#ownBuilds.set(key, programRef)
        const keep = (): void => { if (this.#closing === null) this.#store?.putBuild(key, programRef) }, cas = this.#modulePrograms!.options.cas
        if (cas.storing) void cas.stored([parseCasRef(programRef)]).then(kept => { if (kept) keep() })
        else keep()
      },
      claims: key => {
        const first = new Map<string, ProgramBuildClaim>()
        for (const c of this.#derivationClaims?.claims(key) ?? []) {
          if (c.runtime?.startsWith(this.#derivations?.BUILD_FORMAT_PREFIX ?? '\0') !== true || !this.#claimAllowed(c)) continue
          const id = `${c.signerHex}:${c.outputRoot}`
          const atMs = c.atMs ?? null
          const held = first.get(id)
          if (held === undefined || (atMs !== null && (held.atMs === null || atMs < held.atMs))) first.set(id, { signerHex: c.signerHex, outputRoot: c.outputRoot, atMs })
        }
        const order = (c: ProgramBuildClaim) => c.atMs ?? Number.MAX_SAFE_INTEGER
        return [...first.values()].sort((a, b) => order(a) - order(b) || (a.signerHex < b.signerHex ? -1 : a.signerHex > b.signerHex ? 1 : a.outputRoot < b.outputRoot ? -1 : 1))
      },
    }
  }

  /** The build `key` enough trusted signers claimed alike (`trust` only): null with none, or with claims that disagree. */
  #claimedBuild(key: string): { readonly outputRoot: string; readonly claimers: readonly string[] } | null {
    const policy = this.#deriveOptions?.policy
    if (policy === undefined || policy.mode !== 'trust') return null
    const byOutput = new Map<string, Set<string>>()
    for (const c of this.#derivationClaims?.claims(key) ?? []) {
      if (c.runtime?.startsWith(this.#derivations?.BUILD_FORMAT_PREFIX ?? '\0') !== true || !this.#claimAllowed(c)) continue
      if (policy.trustedSigners !== '*' && !policy.trustedSigners.has(c.signerHex)) continue
      let signers = byOutput.get(c.outputRoot)
      if (signers === undefined) byOutput.set(c.outputRoot, signers = new Set())
      signers.add(c.signerHex)
    }
    const only = byOutput.size === 1 ? [...byOutput][0]! : null
    return only !== null && only[1].size >= policy.threshold ? { outputRoot: only[0], claimers: [...only[1]].sort() } : null
  }

  /** Whether `factId` is an entry of `domain` another device signed (one this replica may leave pending). */
  #othersFact(domain: string, factId: string): boolean {
    const entry = this.#entries.known.get(domain)?.get(factId)
    return entry !== undefined && entry.by !== this.identity.id
  }

  /** The latest derivation answer this replica learned for a descriptor (`cas:sha256-…`): what a run of it read last. */
  #latestAnswer(fn: string): DerivationAnswer | undefined {
    return this.#latestAnswers.get(fn)
  }

  /** Every derivation answer this replica's folds learned, and how it knows it (`basis`: executed, claimed or proven). */
  derivationAnswers(): readonly SettledAnswer[] {
    return [...this.#derivationAnswers.values()]
  }

  /**
   * The derivation hashes of the steps this replica left unexecuted in `domain`
   * for now: its fold waits before the first of them (`interruptedFolds`, reason
   * `derivation-pending`).
   */
  pendingDerivations(name = ROOT_TOPIC): readonly string[] {
    const domain = this.domainOf(name)
    const out = new Set<string>()
    for (const table of this.#derivationTables.get(domain) ?? []) for (const h of table.pending()) out.add(h)
    return [...out].sort()
  }

  /**
   * Resolve steps this replica left pending in `domain` (all, or those named): from a claim that
   * arrived, else by running them here, and fold the domain on from the entry that waited. For the
   * local user acting on what they wait on. Returns how many it resolved.
   */
  resolvePending(name: string, drvHashes?: readonly string[]): Promise<number> {
    const domain = this.domainOf(name)
    return this.#withDomainLock(domain, () => this.#resolvePendingNow(domain, drvHashes))
  }

  async #resolvePendingNow(domain: string, drvHashes?: readonly string[]): Promise<number> {
    let resolved = 0
    // A trusting replica holds none of a pending step's program or state: fetch what the run reaches for
    for (const table of this.#derivationTables.get(domain) ?? []) if (table.hasPending) resolved += (await this.#withContent(() => table.resolvePending(drvHashes))).length
    if (resolved > 0 || this.#interrupted.get(domain)?.reason === 'derivation-pending') {
      await this.#rebuildDomainEngineNow(domain)
      this.#notifyChange([domain])
    }
    return resolved
  }

  /**
   * This device acts on `domain` (its own write): run the steps its fold waits on, so the write folds
   * on the state every replica reaches. With `until`, only what `topics` rest on, until `done`:
   * the steps of entries that write them, or, where what they wait for is not known to be among those,
   * the step the fold stopped at. The others stay pending. Under the caller's domain lock.
   * Stops after `MAX_PENDING_PASSES`, or when a pass resolves nothing twice in a row. Returns
   * whether it resolved any.
   */
  async #actOnPending(domain: string, until?: ActUntil): Promise<boolean> {
    let idle = 0, any = false
    for (let pass = 0; pass < MAX_PENDING_PASSES && idle < 2 && until?.done() !== true; pass++) {
      const stopped = this.#interrupted.get(domain)?.derivation
      const steps = this.#pendingSteps.get(domain) ?? []
      const known = this.#entries.known.get(domain)
      const own = until === undefined ? [] : steps.filter(s => { const entry = known?.get(s.factId); return entry !== undefined && commandTopics(entry).some(t => until.topics.includes(t)) })
      const wanted = own.length > 0 ? own.map(s => s.derivation) : stopped === undefined ? [] : until === undefined ? steps.map(s => s.derivation) : [stopped]
      if (wanted.length === 0) break
      if (await this.#resolvePendingNow(domain, wanted) > 0) { idle = 0; any = true } else idle++
    }
    return any
  }

  /** Until nothing unfinished may change `topics`. */
  #untilFolded(domain: string, topics: readonly string[]): ActUntil {
    return { topics, done: () => this.#engines.get(domain)?.unfinished(topics) !== true }
  }

  /** Who else is there, for `claims-needed.ts`. Null: nobody can know. */
  claimPeers: ClaimPeers | null = null
  #askedAt = Number.NEGATIVE_INFINITY

  /** What this device ran for entries of the log and could claim. */
  readonly #owed: OwedClaims
  /** What it reads of entries older than this is history: nobody signs anything for having read it. */
  readonly #claimsFromMs: number

  /** The device `by` waits for what others ran (`ClaimPeers.ask`). */
  claimsAsked(by: PrincipalId, ask: ClaimAsk): void {
    this.#owed.asked(by, ask)
    this.#claimsDue()
  }

  /** Others came or left (`ClaimPeers.online`). */
  claimPeersChanged(): void {
    this.#owed.peersChanged()
    this.#claimsDue()
  }

  #askForClaims(): void {
    const policy = this.#deriveOptions?.policy
    if (this.claimPeers === null || policy === undefined || policy.mode === 'execute' || this.#now() - this.#askedAt < ASKED_MS / 2) return
    this.#askedAt = this.#now()
    this.claimPeers.ask(claimAsk(policy.mode !== 'claims-only', policy.threshold, policy.trustedSigners, this.claimPeers.online()))
  }

  #computeSpeed: number | null = null
  /** The most WebAssembly fuel this device was seen to compute in a millisecond, null before its first run of some length. What it waited for beside that only makes it look slower. */
  get computeSpeed(): number | null { return this.#computeSpeed }

  #noteSpeed(usage: UsageVector, ms: number): void {
    const fuel = computingFuel(meteredUsage(usage), DEFAULT_COST_SCHEDULE)
    if (ms >= SPEED_RUN_MS) this.#computeSpeed = Math.max(this.#computeSpeed ?? 0, fuel / ms)
  }

  /** For how long to leave the runs of the write `factId` to its author, who is there and makes them too (`claims-needed.ts`). */
  #waitsForAuthor(domain: string, factId: string, cold: boolean): number {
    const entry = this.#entries.known.get(domain)?.get(factId), policy = this.#deriveOptions?.policy
    if (entry === undefined || policy?.mode !== 'trust' || policy.threshold > 1 || !(policy.trustedSigners === '*' || policy.trustedSigners.has(entry.by)) ||
      this.claimPeers?.online()?.has(entry.by) !== true || !this.#claimAllowed({ signerHex: entry.by, factId })) return 0
    const wait = waitsForClaim(this.#expectedFuel(domain, commandTopics(entry)), this.#computeSpeed, cold)
    // One of long ago whose claim never came is not waited for again
    return this.#now() - entry.head.at! < wait ? wait : 0
  }

  readonly #due = new DueWork()

  /** Look again after `ms` whether a step that waits for its claim has to run here: no sync may come by then. */
  #whenDue(ms: number): void {
    // Each has its own time: the first look decides nothing for the others
    this.#due.in(`step ${Math.ceil(this.#now() + ms)}`, ms + 1, () => { void this.#whileOpen(() => this.#resolveDuePending()).catch(() => undefined) })
  }

  /** What the programs of these topics are expected to compute, by what they last did here or where it was claimed; 0 where nobody knows. */
  #expectedFuel(domain: string, topics: readonly string[]): number {
    const bound = new Set(this.bindings().filter(b => b.domain === domain && b.topics.some(topic => topics.includes(topic))).flatMap(b => bindingDerivations(b) ?? []))
    for (const [fn, answer] of [...this.#latestAnswers].reverse()) {
      const fuel = fuelRun(answer)
      if (bound.has(fn) && fuel !== undefined) return fuel
    }
    return 0
  }

  /** What the runs of the last `entries` final entries of `domain` computed: what a device that starts before them computes again. Of those this device folded since it opened. */
  tailFuel(domain: string, entries: number): number {
    if (entries <= 0) return 0
    let fuel = 0
    for (const { factId } of (this.#settledHistory.get(domain) ?? []).slice(-entries)) for (const execKey of this.#factSteps.get(factId)?.keys() ?? []) {
      const answer = this.#derivationAnswers.get(execKey)
      if (answer !== undefined) fuel += fuelRun(answer) ?? 0
    }
    return fuel
  }

  /** Resolve pending steps that waited long enough for a claim, and those a lease acts on, on sync and when the time is over. */
  async #resolveDuePending(): Promise<void> {
    // Who runs nothing waits on, and whoever could claim it may only have come by now
    if (this.#deriveOptions?.policy.mode === 'claims-only' && [...this.#derivationTables.values()].some(tables => [...tables].some(t => t.hasPending))) this.#askForClaims()
    for (const [domain, tables] of this.#derivationTables) {
      const due = [...tables].flatMap(t => t.hasPending ? t.pending(true) : [])
      // A long run of this device goes first, and no sync waits for that
      if (due.length > 0 && this.#heldByOwn(domain)) { void this.#whileOpen(() => this.resolvePending(domain, due)).catch(reportFault); continue }
      if (due.length > 0) await this.resolvePending(domain, due)
      // The user acts in this domain: its fold must not stop before what they act on, as for a write
      const acting = this.demand.held().filter(l => l.acting && l.domain === domain)
      if (acting.length > 0 && this.#pendingSteps.has(domain)) {
        const topics = acting.flatMap(l => l.topic ?? [])
        await this.#withDomainLock(domain, () => this.#actOnPending(domain, topics.length < acting.length ? undefined : this.#untilFolded(domain, topics)))
      }
    }
  }

  /** Whether an indexed claim's signer held `decide` on the page (`canDecideDerivation`). */
  #claimAllowed(claim: { readonly signerHex: string; readonly factId: string }): boolean {
    return claimAllowed(this.#derivationAccess, claim)
  }

  /** Load `chronolog:derive` (once), and index the claims seen so far. */
  #ensureDerivations(): Promise<void> {
    return ensureDerivations(this.#derivationAccess)
  }
  /** Derivation answers this session's folds learned, by execution key: how each is known (executed or claimed). */
  readonly #derivationAnswers = new Map<string, SettledAnswer>()
  /** The latest of them for each descriptor, whole (`#latestAnswer`). */
  readonly #latestAnswers = new Map<string, DerivationAnswer>()
  /** Writes this device prepares that an abort may stop, by entry id (`simulate`). */
  readonly #abortable = new Map<string, AbortSignal>()
  readonly #overturnedDomains = new Set<string>()
  /** Per domain, how many bytes the runs were worth that this device left unclaimed since its last claim. */
  readonly #worthLeft = new Map<string, number>()
  /** Each domain's derivation tables (one per granted binding). */
  readonly #derivationTables = new Map<string, Set<DerivationTable>>()
  /** What claims this session saw contradicted: disputes, equivocations, overturned answers. */
  readonly #derivationEvidence: DerivationEvidence[] = []

  /** What this session paid since it opened: content fetched, guest runs, steps by basis, folds. */
  costs(): SessionCostSnapshot {
    return this.#costs.snapshot()
  }

  /**
   * Hear how far each cold content read is (`ContentProgress`): a blob read whole
   * (`fetchContent`, `app.content.get`) or a tree a run reads whole (a package a fold fetches).
   * Reports come at most every 100 ms per read, and once more when it ends (`done`). Reads of
   * single nodes (a page, a range) and reads of held content report nothing. Display only: no
   * fold, hash or replay sees it. Returns the unsubscribe.
   */
  onContentProgress(listener: (progress: ContentProgress) => void): () => void {
    return this.#contentProgress.on(listener)
  }

  /**
   * How the derivation answers this replica holds were obtained, for one topic, one domain or the
   * whole log: run here, taken from claims (and whose), from proofs, and which claims it checked.
   */
  attestation(target: { readonly domain?: string; readonly topic?: string } = {}): DerivationAttestation {
    let executed = 0, claimed = 0, proven = 0, verified = 0, overturned = 0, pending = 0
    const claimers = new Set<string>(), asked = target.domain === undefined ? undefined : this.domainOf(target.domain)
    for (const [domain, tables] of this.#derivationTables) {
      if (asked !== undefined && domain !== asked) continue
      for (const table of tables) {
        if (target.topic !== undefined && !this.#tableAnswers(table, domain, target.topic)) continue
        const a = table.attestation()
        executed += a.executed
        claimed += a.claimed
        proven += a.proven
        verified += a.verified
        overturned += a.overturned
        pending += a.pending
        for (const c of a.claimers) claimers.add(c)
      }
    }
    // The steps of entries a fold kept from before a reopen (not folded here since): each derivation once
    const counted = new Set<string>()
    for (const [factId, steps] of this.#keptSteps) {
      if (this.#foldedHere.has(factId)) continue
      const domain = this.#domainOfFact(factId)
      if (domain === undefined || (asked !== undefined && domain !== asked)) continue
      const held = this.#entries.known.get(domain)?.get(factId)
      if (target.topic !== undefined && (held === undefined || !commandTopics(held).includes(target.topic))) continue
      for (const step of steps) {
        if (counted.has(step.drvHash)) continue
        counted.add(step.drvHash)
        if (step.basis === 'executed') executed += 1
        else if (step.basis === 'claimed') claimed += 1
        else if (step.basis === 'proven') proven += 1
        else if (step.basis === 'verified') verified += 1
        else if (step.basis === 'overturned') overturned += 1
        else pending += 1
        for (const c of step.claimers) claimers.add(c)
      }
    }
    return { executed, claimed, proven, verified, overturned, pending, claimers: [...claimers].sort() }
  }

  /**
   * How what one entry folded to was obtained (a trust badge on a result): each derivation step its
   * fold used, and the entry's `basis`, the first that applies of `overturned` (a claim it used was
   * contradicted here; the run's answer is used now), `pending`, `claimed`, `proven`, `verified`,
   * `executed` (also when its fold used no step). An entry kept folded from before a reopen shows the
   * steps kept with that fold; one behind the step its domain's fold stops at is `pending`. Null for
   * an entry this replica does not hold (one under the checkpoint it started from: that checkpoint
   * stands for it), or holds unfolded.
   */
  factAttestation(factId: string): FactAttestation | null {
    const found = this.#stepsOf(factId)
    if (found === undefined) return null
    const kept = this.#foldedHere.has(factId) ? undefined : this.#keptSteps.get(factId)
    // Folded ahead of the step its domain's fold stops at, or waiting for a step of its own there
    const ahead = this.#engines.get(found.domain)?.ahead.getOutcome(factId, 0) !== undefined || this.#pendingSteps.get(found.domain)?.some(s => s.factId === factId) === true
    if (!this.#foldedHere.has(factId) && kept === undefined && !ahead) {
      // It rests on a step that waits: it waits with it
      return this.#interrupted.has(found.domain) ? { factId, domain: found.domain, basis: 'pending', claimers: [], steps: [] } : null
    }
    const steps: DerivationStep[] = kept !== undefined ? [...kept] : []
    for (const [execKey, table] of kept !== undefined ? [] : found.steps) {
      const step = table.step(execKey)
      if (step !== undefined) steps.push(step)
    }
    steps.sort((a, b) => a.drvHash < b.drvHash ? -1 : a.drvHash > b.drvHash ? 1 : 0)
    const basis = FACT_BASIS_ORDER.find(b => steps.some(s => s.basis === b)) ?? 'executed'
    const claimers = [...new Set(steps.flatMap(s => s.claimers))].sort()
    const proofRef = steps.find(s => s.proofRef !== undefined)?.proofRef
    return { factId, domain: found.domain, basis, claimers, ...(proofRef === undefined ? {} : { proofRef }), steps }
  }

  /** Entries this session folded itself. */
  readonly #foldedHere = new Set<string>()
  /** Steps of entries kept folded from before a reopen (`LogFoldSnapshot.steps`), until folded again. */
  readonly #keptSteps = new Map<string, readonly DerivationStep[]>()
  /** The answers those steps used (`readsRoot`, `outputRoot`), until the entry is folded again. */
  readonly #keptOutputs = new Map<string, readonly KeptOutput[]>()

  /** The steps of `items` as a fold snapshot keeps them. */
  #keepSteps(items: readonly FoldItem[]): KeptFactSteps {
    const claimers: string[] = []
    const index = new Map<string, number>()
    const at = (c: string) => { let i = index.get(c); if (i === undefined) { index.set(c, i = claimers.length); claimers.push(c) } return i }
    const facts: Record<string, KeptFactSteps['facts'][string]> = {}
    for (const { id } of items) {
      const a = this.#foldedHere.has(id) ? this.factAttestation(id) : null
      const steps = a !== null ? a.steps : this.#keptSteps.get(id)
      if (steps === undefined || steps.length === 0) continue
      // The answer each step used, so a warm reopen holds it without folding again
      const answers = new Map<string, { readonly readsRoot: string; readonly outputRoot: string }>()
      if (a !== null) {
        for (const execKey of this.#factSteps.get(id)?.keys() ?? []) {
          const answer = this.#derivationAnswers.get(execKey)
          if (answer !== undefined) answers.set(answer.keys.drvHash, answer)
        }
      } else for (const o of this.#keptOutputs.get(id) ?? []) answers.set(o.drvHash, o)
      facts[id] = steps.map(s => {
        const answer = answers.get(s.drvHash)
        return {
          drvHash: s.drvHash, basis: s.basis, claimers: s.claimers.map(at), ...(s.proofRef === undefined ? {} : { proofRef: s.proofRef }),
          ...(answer === undefined ? {} : { readsRoot: answer.readsRoot, outputRoot: answer.outputRoot }),
        }
      })
    }
    return { claimers, facts }
  }

  /** Take the steps a restored fold snapshot kept (a malformed entry is skipped). */
  #restoreSteps(kept: KeptFactSteps | undefined): void {
    if (kept === undefined || typeof kept !== 'object' || !Array.isArray(kept.claimers)) return
    const claimer = (i: unknown): string[] => typeof i === 'number' && typeof kept.claimers[i] === 'string' ? [kept.claimers[i]] : []
    for (const [id, steps] of Object.entries(kept.facts ?? {}) as [string, unknown][]) {
      if (!Array.isArray(steps)) continue
      const out: DerivationStep[] = []
      const outputs: KeptOutput[] = []
      for (const raw of steps as unknown[]) {
        const s = raw as { readonly drvHash?: unknown; readonly basis?: unknown; readonly claimers?: unknown; readonly proofRef?: unknown; readonly readsRoot?: unknown; readonly outputRoot?: unknown } | null
        if (s === null || typeof s !== 'object' || typeof s.drvHash !== 'string' || typeof s.basis !== 'string' || !STEP_BASES.has(s.basis)) continue
        out.push({ drvHash: s.drvHash, basis: s.basis as DerivationStep['basis'], claimers: Array.isArray(s.claimers) ? (s.claimers as unknown[]).flatMap(claimer) : [],
          ...(typeof s.proofRef === 'string' ? { proofRef: s.proofRef } : {}) })
        if (typeof s.readsRoot === 'string' && typeof s.outputRoot === 'string') outputs.push({ drvHash: s.drvHash, basis: s.basis as DerivationStep['basis'], readsRoot: s.readsRoot, outputRoot: s.outputRoot })
      }
      this.#keptSteps.set(id, out)
      if (outputs.length > 0) this.#keptOutputs.set(id, outputs)
      else this.#keptOutputs.delete(id)
    }
  }

  /**
   * Run here every claimed answer behind a topic, a domain or the whole log (the user's Verify),
   * whatever the verification policy. A claim the run contradicts is reported
   * (`derivationEvidence`) and its domain folds again. Returns how many answers it ran and how many
   * of them it overturned. A replica that never executes (`claims-only`) runs nothing.
   */
  async verify(target: DemandTarget = {}): Promise<{ readonly verified: number; readonly overturned: number; readonly fuel: number }> {
    let verified = 0, overturned = 0
    const fuelBefore = this.#costs.snapshot().fuel
    // An entry's Verify runs the claimed answers its fold used, and only those
    const ofFact = target.factId === undefined ? null : await this.#foldedStepsOf(target.factId)
    for (const domain of [...this.#derivationTables.keys()].sort()) {
      if (target.domain !== undefined && domain !== target.domain) continue
      if (ofFact != null && domain !== ofFact.domain) continue
      await this.#withDomainLock(domain, async () => {
        for (const table of this.#derivationTables.get(domain) ?? []) {
          if (!table.executes || !table.hasClaimed) continue
          if (target.topic !== undefined && !this.#tableAnswers(table, domain, target.topic)) continue
          if (ofFact != null && ![...ofFact.steps.values()].includes(table)) continue
          // One tally across the reruns after a fetch: a step verified before the fault stays counted
          const tally: VerifyTally = { verified: 0, overturned: [] }
          const run = await this.#withContent(() => table.verifyClaimed(ofFact == null ? undefined : a => ofFact.steps.get(a.keys.execKey) === table, tally))
          verified += run.verified + run.overturned.length
          overturned += run.overturned.length
        }
        if (!this.#overturnedDomains.has(domain)) return
        await this.#foldAnew(domain)
        this.#overturnedDomains.delete(domain)
        this.#notifyChange([domain])
      })
    }
    return { verified, overturned, fuel: this.#costs.snapshot().fuel - fuelBefore }
  }

  /**
   * Check again the proofs behind an entry, a topic, a domain or the whole log (the user's "check the
   * proof"): each proven answer is adopted anew with this replica's verifier. One that no longer
   * verifies is dropped, and its domain folds again (the step is answered another way).
   */
  async checkProofs(target: DemandTarget = {}): Promise<{ readonly checked: number; readonly failed: number }> {
    let checked = 0, failed = 0
    const ofFact = target.factId === undefined ? null : await this.#foldedStepsOf(target.factId)
    for (const domain of [...this.#derivationTables.keys()].sort()) {
      if (target.domain !== undefined && domain !== target.domain) continue
      if (ofFact != null && domain !== ofFact.domain) continue
      await this.#withDomainLock(domain, async () => {
        let dropped = 0
        for (const table of this.#derivationTables.get(domain) ?? []) {
          if (target.topic !== undefined && !this.#tableAnswers(table, domain, target.topic)) continue
          const run = await this.#withContent(() => table.recheckProofs(ofFact == null ? undefined : k => ofFact.steps.get(k) === table))
          checked += run.checked
          failed += run.failed
          dropped += run.failed
        }
        if (dropped === 0) return
        await this.#foldAnew(domain)
        this.#notifyChange([domain])
      })
    }
    return { checked, failed }
  }

  /**
   * Run `work` (executing derivations outside a fold: verification), fetching from the log the
   * content it reaches for and does not hold, as the fold does, and running it again. A replica that
   * trusted a claim holds none of the step's program or state until it runs the step here. A node
   * the log does not hold, or one already fetched for, fails the work.
   */
  async #withContent<T>(work: () => Promise<T>): Promise<T> {
    const tried = new Set<string>()
    for (;;) {
      try { return await work() } catch (err) {
        const rec = err !== null && typeof err === 'object' ? err as { readonly code?: unknown; readonly hash?: unknown; readonly within?: unknown; readonly nodes?: unknown } : {}
        // What is read of a larger tree comes with all of it, in one round trip
        const within = rec.code === 'MISSING_DEPENDENCY' && typeof rec.within === 'string' ? rec.within : null
        // Nodes read alone (a run's package roots) come alone, in one round trip
        const alone = (err instanceof FoldInterruptedError ? err.nodes
          : rec.code === 'MISSING_DEPENDENCY' && Array.isArray(rec.nodes) && (within === null || tried.has(within)) ? rec.nodes as readonly string[] : []).filter(h => !tried.has(`alone:${h}`))
        if (alone.length > 0 && tried.size < 4096) {
          // Under their own keys: a later read of such a package whole still fetches its tree
          for (const h of alone) tried.add(`alone:${h}`)
          await this.fetchContent(alone, undefined, { links: false })
          continue
        }
        const missing = err instanceof FoldInterruptedError && err.reason === 'missing-content' ? [...err.missing, ...err.trees]
          : rec.code === 'MISSING_DEPENDENCY' && typeof rec.hash === 'string' ? [within ?? rec.hash] : []
        const fresh = missing.filter(h => !tried.has(h))
        if (fresh.length === 0 || tried.size >= 4096) throw err
        for (const h of fresh) tried.add(h)
        await this.fetchContent(fresh)
      }
    }
  }

  /**
   * The previews the held entries of a domain (or all) carry, oldest first: on `topic`, by `authorHex`.
   * Entries the log refused or withdrew show none. Nothing is fetched (`readPreview` reads one).
   */
  previews(filter: { readonly domain?: string; readonly topic?: string; readonly authorHex?: string } = {}): readonly LogPreview[] {
    const out: LogPreview[] = [], asked = filter.domain === undefined ? undefined : this.domainOf(filter.domain)
    for (const [domain, facts] of this.#entries.known) {
      if (domain === AUTHORITY_DOMAIN || (asked !== undefined && domain !== asked)) continue
      if (domainLabel(this.#domainSpecs.get(domain)) !== 'public') continue
      const shown = (factId: string) => this.factStatus(domain, factId) !== 'refused' && !this.contentGone(domain, factId)
      const listed = new Set<string>()
      for (const [factId, entry] of facts) {
        const authorHex = entry.by
        if (filter.authorHex !== undefined && authorHex !== principalOf(filter.authorHex)) continue
        const previews = previewsOf(entry)
        if (previews.length === 0 || !shown(factId)) continue
        for (const p of previews) {
          if ((filter.topic === undefined || p.topic === filter.topic) && !listed.has(`${factId}:${p.topic}`)) {
            listed.add(`${factId}:${p.topic}`)
            out.push({ ...p, domain, factId, authorHex, authorTimeMs: entry.head.at })
          }
        }
      }
    }
    return out.sort((a, b) => (a.authorTimeMs ?? 0) - (b.authorTimeMs ?? 0) || (a.factId < b.factId ? -1 : a.factId > b.factId ? 1 : 0))
  }

  /**
   * A preview's bytes, its one node fetched alone if this device lacks it: call it when the preview
   * shows (a visible summary), never ahead. Null when it is not a leaf of its declared size.
   */
  readPreview(preview: PreviewAttachment): Promise<Uint8Array | null> {
    const cas = this.#modulePrograms?.options.cas
    if (cas === undefined) return Promise.resolve(null)
    return readPreview(cas, preview, hash => this.fetchContent([hash], undefined, { links: false }))
  }

  /** The derivation answers this replica holds, by derivation: the output it uses and how it knows it. */
  derivationOutputs(): readonly { readonly drvHash: string; readonly outputRoot: string; readonly readsRoot: string; readonly basis: DerivationAnswer['basis'] }[] {
    const out = new Map<string, { readonly drvHash: string; readonly outputRoot: string; readonly readsRoot: string; readonly basis: DerivationAnswer['basis'] }>()
    for (const a of this.#derivationAnswers.values()) out.set(`${a.keys.drvHash}:${a.readsRoot}`, { drvHash: a.keys.drvHash, outputRoot: a.outputRoot, readsRoot: a.readsRoot, basis: a.basis })
    // A fold kept from before a reopen holds the answers it used without folding again
    for (const [factId, kept] of this.#keptOutputs) {
      if (this.#foldedHere.has(factId)) continue
      for (const o of kept) {
        const key = `${o.drvHash}:${o.readsRoot}`
        if (!out.has(key)) out.set(key, { drvHash: o.drvHash, outputRoot: o.outputRoot, readsRoot: o.readsRoot, basis: keptAnswerBasis(o.basis) })
      }
    }
    return [...out.values()]
      .sort((a, b) => a.drvHash < b.drvHash ? -1 : a.drvHash > b.drvHash ? 1 : a.readsRoot < b.readsRoot ? -1 : a.readsRoot > b.readsRoot ? 1 : 0)
  }

  /** Claims this session found contradicted (the evidence a challenge carries), oldest first. */
  get derivationEvidence(): readonly DerivationEvidence[] {
    return [...this.#derivationEvidence]
  }
  readonly #invalidEntries: InvalidLogEntry[] = []
  readonly #settledHistory = new Map<string, SettledCommandRecord[]>() // domain -> ordered settled commands with exact links
  readonly #settledFactIds = new Map<string, Set<string>>() // domain -> O(1) settled factId set
  readonly #warmFoldTopics = new Set<string>() // topics with prior fold content fetches (warm CoW deltas)
  /**
   * Per domain, what the live engine folded: the first `settledCount` records of `settled`, then
   * `provisional` in fold order. Never changed in place (a snapshot keeps it): a settled record
   * inserted inside that prefix copies the history array first.
   */
  readonly #shownFolds = new Map<string, Omit<FoldedCut, 'engine'>>()
  readonly #pendingOutbox: PendingOutboxItem[] = []
  /** The sessions over this store (a profile's tabs), so one takes over what another leaves unsent. */
  readonly #writers: OutboxWriters | null
  /** Claims this device disproved by running them, kept in the store: never taken again. */
  readonly #disproved = new Set<string>()
  #rewrappedTotal = 0
  #online = true
  readonly #authorityRoots = new AuthorityRoots()
  /** This session's own fold of the log's authority domain (from the host), once it has the genesis. */
  #authorityView: LogAuthorityView | null = null
  readonly #modulePrograms: ModulePrograms | null
  readonly #deriveOptions: NonNullable<LogSessionOptions['modules']>['derive']
  readonly #residentTopics?: ReadonlySet<string>
  readonly interests: TopicAffinityController
  readonly #deferredFoldDomains = new Set<string>()
  readonly #store: LogSessionStore | null
  /** What that writes to. */
  readonly #bytes: BytesStore | null
  readonly #onBindings: (() => void) | undefined
  #privateContentBridge: {
    readonly get: (ref: JsonValue) => Promise<Uint8Array | null>
  } | null = null

  /** What opens content that people sealed (wired by `LogApplicationSession`). */
  setPrivateContentBridge(bridge: {
    readonly get: (ref: JsonValue) => Promise<Uint8Array | null>
  } | null): void {
    this.#privateContentBridge = bridge
  }

  /** @internal */
  get privateContentBridge() { return this.#privateContentBridge }

  /** `rulesAlone`: it holds the rules and no other domain. */
  constructor(options: LogSessionOptions, rulesAlone = false) {
    assertLogSessionOptions(options)
    assertGenesis(options.genesis, options.logId)
    this.#genesis = options.genesis
    this.logId = options.logId
    this.identity = options.identity
    this.orderingKey = options.orderingKey ?? null
    this.#gatherMs = options.gatherMs ?? CONTACT_MS
    this.validates = options.validates ?? true
    if (this.orderingKey?.publicKeyHex === this.identity.publicKeyHex) throw new Error('ORDERING_KEY_IN_USE: the session orders with a key of its own, not with its identity')
    this.interests = new TopicAffinityController(options.topicAffinity)
    this.interests.onChange(() => {
      if (this.#closing !== null) return
      if (this.#deferredFoldDomains.size > 0) void this.flushDeferredFolds().catch(() => undefined)
    })
    this.#firstHost = options.host ?? null
    this.#at = new AtHost(this.#firstHost === null ? null : this.#metered(this.#firstHost), false, () => this.#hostWatch)
    const saveData = options.idlePrefetch === false ? undefined : options.idlePrefetch?.saveData
    if (saveData !== undefined) this.#savesData = typeof saveData === 'function' ? saveData : () => saveData
    if (options.idlePrefetch !== undefined && options.idlePrefetch !== false && options.idlePrefetch.storageFree !== undefined) this.#storageFree = options.idlePrefetch.storageFree
    this.#idle = this.#openIdlePrefetch(options)
    if (options.idlePrefetch !== undefined && options.idlePrefetch !== false && options.idlePrefetch.visible !== undefined) this.#visible = options.idlePrefetch.visible
    this.#onBindings = options.onBindings
    this.#now = options.now ?? Date.now
    this.#computePool = options.computePool ?? null
    this.#claimsFromMs = this.#now() - CLAIMS_LATEST_MS
    this.#owed = new OwedClaims({
      id: this.identity.id, now: this.#now, online: () => this.claimPeers?.online() ?? null,
      mayClaim: id => this.#authorityView === null || (isJoined(this.#authorityView.latest().registers, id) && this.#authorityView.canDecideDerivation(id, Number.MAX_SAFE_INTEGER)),
      claimedBy: run => claimedBy(this.#derivationAccess, run),
    })
    this.#finalityJets = options.finalityJets
    if (options.residentTopics) this.#residentTopics = new Set(options.residentTopics)
    this.#bytes = options.store ?? null
    this.#store = options.store === undefined ? null : new LogSessionStore(options.store, options.logId)
    this.keys = new LogKeys((id, key) => this.#store?.putKey(id, key), hexToBytes(options.identity.publicKeyHex))
    this.#entries = new EntryLogs(this.#entryHost())
    this.#votes = new SessionVotes(this.#votesHost(options.store ?? null), this.identity.id)
    const { engine } = options
    const voting = {
      votes: this.#votes, clock: { now: () => this.#now(), after: options.after ?? ((ms: number, run: () => void) => systemClock.after(ms, run)) }, engine: engine === undefined ? null : () => engine('bft-qc'),
      mayVote: () => this.#votesRead && this.#votes.votes,
      // No sync follows it: the others wait for it now
      given: () => { this.#votesGoOut(); void this.#whileOpen(() => this.#refoldVoted()).catch(() => undefined) },
    }
    this.#members = new SessionMembers({
      closings: voting,
      places: { ...voting, tags: () => this.#members.on?.tags ?? null },
      tags: {
        logId: this.logId, identity: this.identity, store: options.store ?? null, now: () => this.#now(), links: () => this.tagLinks, relay: () => this.tagRelay, domains: () => this.#allDomains(), tagsFrom: options.tagsFrom,
        wrapKeyOf: id => this.#authorityView?.latest().registers.wrapKeys.get(id),
        // Whoever can't open a domain couldn't check whose a vote is
        groups: domain => (domain === AUTHORITY_DOMAIN ? this.#authorityTagGroups() : domainLabel(this.#domainSpecs.get(domain)) === 'public' ? this.#members.on?.places.tagGroups(domain) ?? null : null),
        voters: () => this.#tagVoters(),
        member: id => this.#authorityView?.latest().registers.wrapKeys.has(id) === true,
        groupFor: (domain, factId) => this.#confirmGroup(domain, factId),
        statusOf: (domain, factId) => { const s = this.factStatus(domain, factId, true); return s === 'final' || s === 'accepted' || s === 'refused' ? s : null },
        onConfirm: domain => { this.#notifyChange([domain]) },
        last: domain => { const tip = this.#votes.isBare(domain) ? this.#votes.held(domain)?.tip(this.identity.id) : undefined; return tip === undefined ? null : bytesToHex(entryCopy(hexToBytes(tip.id), null)) },
        show: async domain => { await this.#votes.show(domain); voting.given() },
        named: (domain, copy, by) => this.#withPeerVotes(domain, () => this.#entries.named(votesDomain(domain), copy, by)),
        here: (from, { from: period, said }) => { this.#presence()?.take(from, period, said) },
        take: (domain, votes) => this.#takePeerVotes(domain, votes.map(entry => ({ entry, tagged: true as const }))),
        vote: (domain, copy) => this.#entries.entry(votesDomain(domain), copy), bytes: (domain, copy) => this.#entries.row(votesDomain(domain), copy)?.entry,
      },
      presence: {
        logId: this.logId, identity: this.identity, now: () => this.#now(), validates: () => this.validates, links: () => this.tagLinks, relay: () => this.tagRelay,
        authority: () => { const view = this.#authorityView, genesis = this.#genesis, policy = this.#settlement(AUTHORITY_DOMAIN); return view === null || policy === null ? null : { view, genesis, policy } },
        submit: assertions => this.submitAuthority(assertions),
      },
      ready: domains => this.#whileOpen(() => this.#refold(domains)),
    })
    this.#entries.on((domain, votes) => { const on = votedOn(domain)!; if (this.#votes.take(on, votes)) { this.#votesMoved.add(on); this.#compareSoon(); this.#votesForCheckpoint(on) } })
    this.seatSecrets = new SeatSecrets({
      logId: options.logId, identity: options.identity, store: this.#store,
      registers: () => this.#authorityView?.latest().registers,
      submit: async digests => (await this.submitAuthority([{ relation: 'seat_secret', ...digests }])).ok,
      fetch: group => this.#ownLockbox(group, null),
      keep: async boxes => {
        if (!this.host) return false
        await this.storeLockboxes(boxes)
        return true
      },
    })
    this.signing = options.signing ?? null
    if (this.signing !== null && this.orderingKey === null) throw new Error('ORDERING_KEY_MISSING: the journal is of what `orderingKey` signed')
    if (this.signing !== null && !this.signing.isOf(this.logId, this.orderingKey!.publicKeyHex)) throw new Error('CONSENSUS_JOURNAL_IDENTITY: the journal is of another key or log')
    const locks = this.#store === null ? null : platformLocks()
    this.#writers = locks === null ? null : new OutboxWriters(locks, writer => this.#takeOutbox(writer))
    this.#begins = options.begins ?? null
    this.#store?.putGenesis(this.#genesis, options.begins)
    this.#ensureAuthorityView()
    const modules = options.modules === undefined ? undefined : { ...options.modules }
    const derive = this.#deriveOptions = captureLogDeriveOptions(modules?.derive)
    if (modules !== undefined) this.#claimBacklog = []
    // Two small reads, of which nobody waits here: the first content asked for is then not looked for in vain
    modules?.cas.loadWhole()?.catch(() => {})
    this.#modulePrograms = modules === undefined ? null : new ModulePrograms({
      logId: options.logId,
      cas: modules.cas,
      sandbox: meteredSandbox(modules.sandbox, () => this.#costs.add('reducerCalls')),
      // This device's writes fold as `own` work on a pooled host
      localAuthor: this.identity.id,
      batch: new BatchSource(modules.cas, {
        creator: async () => hexToBytes(this.#genesis.creator),
        key: this.keyOf,
        label: domain => domainLabel(this.#domainSpecs.get(domain)) ?? 'public',
        topics: domain => this.#states.topics(domain),
        topicsReady: () => this.#states.topicsReady(),
        parts: (domain, hashes) => this.#states.nodes(domain, hashes),
        bad: (domain, hash) => { this.#states.parts(domain).bad(hash) },
        epoch: (domain, atMs) => this.#states.epochOf(domain, atMs),
        keys: (domain, epoch) => this.#states.topicKeys(domain, epoch),
        declared: async (domain, ids, atMs) => (await this.#ownContent()).declared(modules.cas, domain, ids, atMs, true),
        content: async (domain, hash) => {
          if (await modules.cas.get(hash, 'public') !== null) return
          const isPublic = domainLabel(this.#specOf(domain)) === 'public'
          if (isPublic) await this.#states.refuseForeign([hash])
          await this.fetchContent([hash], undefined, { isPublic })
        },
      }),
      ...(modules.maxMemoryBytes !== undefined ? { maxMemoryBytes: modules.maxMemoryBytes } : {}),
      runs: binding => this.#runOf(binding),
      opens: binding => this.#opens(binding),
      declared: async (...asked) => (await this.#ownContent()).read(...asked),
      deriveHost: async binding => {
        const descriptors = bindingDerivations(binding)
        if (descriptors === null) return undefined
        await this.#ensureDerivations()
        const claims = this.#derivationClaims!
        const label = domainLabel(this.#domainSpecs.get(binding.domain))
        const isPrivate = label !== 'public'
        const evidence = (e: DerivationEvidence) => { this.#derivationEvidence.push(e) }
        const table: DerivationTable = new this.#derivations!.DerivationTable({
          cas: modules.cas,
          partition: isPrivate ? 'private' : 'public',
          memoScope: label ?? 'public',
          ...(isPrivate ? {
            privateContent: {
              get: ref => this.#privateContentBridge ? this.#privateContentBridge.get(ref) : Promise.reject(new FoldInterruptedError({ reason: 'host-fault', detail: 'PRIVATE_CONTENT_UNAVAILABLE' })),
            },
          } : {}),
          sandbox: modules.sandbox,
          allowed: new Set(descriptors),
          // Private domains honor configured derive policy (e.g. `derive: 'submitters'` adopts sealed
          // private execution claims inside encrypted entries and falls back to local execution otherwise).
          policy: derive?.policy ?? { mode: 'execute' },
          ...(derive?.processProofs === undefined ? {} : { processProofs: derive.processProofs }),
          proofs: drvHash => claims.proofs(drvHash, label),
          claims: drvHash => claims.claims(drvHash, label).filter(c => this.#claimAllowed(c)),
          // Another device's step stays unexecuted for a while where its author may spare this device the run
          ...(derive?.policy.mode !== 'trust' ? {} : { defer: {
            now: this.#now,
            // Not while the user acts on a topic the table answers for: its steps run as they fold
            forMs: (factId: string | undefined, cold: boolean): number =>
              factId === undefined || !this.#othersFact(binding.domain, factId) || this.demand.actsOn(binding.domain, this.#tableTopics(table, binding.domain))
                ? 0 : this.#waitsForAuthor(binding.domain, factId, cold),
          } }),
          fetchClaimNodes: (hashes, sealed) => this.#fetchClaimNodes(binding.domain, hashes, sealed),
          fetchMissing: missing => this.#fetchForRun(modules.cas, binding.domain, missing),
          imageNamed: hash => this.imageNamed(hash),
          builds: this.#buildsFor(binding.domain, binding.topics),
          fetchProgram: async ref => {
            const node = await modules.cas.get(ref.slice('cas:sha256-'.length), 'public')
            // The program and packages with all they link: about one answer per byte budget
            if (node !== null) await this.fetchContent(node.links)
          },
          // A run's program, package roots, checkpoint metadata/adaptive memory, and earlier drive files
          // (DerivationTable restricts private domains to public program/image/package hashes only)
          prefetchRun: (hashes, request) => this.fetchContent(hashes, undefined,
            { isPublic: !isPrivate, ...(request?.links === false ? { links: false } : request?.closure !== undefined ? { closure: request.closure } : {}) }),
          ...(this.host?.fetchBlob !== undefined ? {
            fetchBlob: (rootHash: string, opts?: { readonly mediaType?: 'wasm' | 'octet-stream' | 'pack'; readonly encoding?: 'gzip'; readonly signal?: AbortSignal }) =>
              this.#blobOf(this.host!, rootHash, opts),
          } : {}),
          onHostHolds: hashes => { for (const h of hashes) this.#at.holds.add(h) },
          earlierAnswer: fn => this.#latestAnswer(fn),
          // What this device runs to prepare its own write can be aborted (`submit` with a signal).
          abortFor: factId => factId === undefined ? undefined : this.#abortable.get(factId),
          ...(derive?.runLane === undefined ? {} : { runLane: derive.runLane }),
          logId: this.logId,
          isDeterministicCode: isDeterministicSandboxCode,
          onRun: () => this.#costs.add('instantiations'),
          onUsage: (usage, ms) => { this.#costs.add('fuel', computeTotalFuel(meteredUsage(usage), DEFAULT_COST_SCHEDULE)); this.#noteSpeed(usage, ms) },
          onVerify: () => this.#costs.add('verifiedSteps'),
          onPending: (_, forMs) => { this.#costs.add('pendingSteps'); this.#askForClaims(); this.#whenDue(forMs) },
          ...(isPrivate ? {} : {
            onResumeAdvice: hotPages => this.#idleAdvice(binding, table, hotPages),
            onBlindResume: (root, memoryBytes) => this.#idleImage(root, memoryBytes),
          }),
          onAnswer: a => {
            this.#costs.add(a.basis === 'executed' ? 'executedSteps' : a.basis === 'claimed' ? 'trustedSteps' : 'provenSteps')
            // A process this replica follows by claims: its program may come while idle
            if (!isPrivate && a.basis === 'claimed' && a.profile === 'wasi-proc-v3') this.#idleProgram(binding, a.request.fn)
            this.#derivationAnswers.set(a.keys.execKey, this.#derivations!.settledAnswer(a))
            // The latest is the last
            this.#latestAnswers.delete(a.request.fn)
            this.#latestAnswers.set(a.request.fn, a)
          },
          onUse: (a, factId) => {
            // What a simulation or a branch runs is for no entry of the log
            const entry = factId === undefined ? undefined : this.#entries.known.get(binding.domain)?.get(factId)
            if (factId === undefined || entry === undefined) return
            let steps = this.#factSteps.get(factId)
            if (steps === undefined) this.#factSteps.set(factId, steps = new Map<string, DerivationTable>())
            steps.set(a.keys.execKey, table)
            if (a.basis !== 'executed') return
            this.#owed.ran(JSON.stringify([binding.domain, a.keys.execKey]), { domain: binding.domain, answer: a, factId, by: entry.by, forLater: entry.head.at! >= this.#claimsFromMs })
          },
          onDispute: d => evidence({ kind: 'dispute', domain: binding.domain, topic: binding.topics[0]!, drvHash: d.drvHash, outputs: d.outputs }),
          onEquivocation: (signerHex, drvHash, readsRoot) => evidence({ kind: 'equivocation', domain: binding.domain, topic: binding.topics[0]!, drvHash, signerHex, readsRoot }),
          isDisproved: key => this.#disproved.has(key),
          onOverturn: o => {
            this.#costs.add('overturnedSteps')
            // Kept, so a reopened replica never shows the false answer again before verifying
            this.#disproved.add(o.disproof)
            this.#store?.putDisproof({ disproof: o.disproof, domain: binding.domain, drvHash: o.drvHash, claimedOutputRoot: o.claimedOutputRoot, claimers: o.claimers })
            // Verification can stop on the next answer. Invalidate now, before that await.
            this.#dropFolds(binding.domain)
            this.#overturnedDomains.add(binding.domain)
            evidence({ kind: 'overturn', domain: binding.domain, topic: binding.topics[0]!, drvHash: o.drvHash, claimedOutputRoot: o.claimedOutputRoot, executedOutputRoot: o.executedOutputRoot, claimers: o.claimers })
          },
        })
        let tables = this.#derivationTables.get(binding.domain)
        if (tables === undefined) this.#derivationTables.set(binding.domain, tables = new Set())
        tables.add(table)
        this.#tablePrograms.set(table, binding.programHash)
        return table
      },
    })
    this.#rulesAlone = rulesAlone
    for (const prog of options.programs ?? []) this.#programs.set(prog.hash, prog)
    for (const b of options.initialBindings ?? []) this.#initialBindings.push({ domain: this.domainOf(b.topic), topic: b.topic, programHash: b.programHash, initialState: structuredClone(b.initialState ?? {}) })
    this.#holdDomains(domainsOf(options.genesis).records)
    if (this.#rulesOrdered()) this.#readyOrders().catch(() => undefined)
  }

  readonly #rulesAlone: boolean
  readonly #domainListeners = new Set<(domain: string) => void>()
  /** Call `listener` with each domain that this session holds from now on: the rules named it after the log began (docs/ONE_TREE.md). */
  onDomain(listener: (domain: string) => void): () => void {
    this.#domainListeners.add(listener)
    return () => { this.#domainListeners.delete(listener) }
  }

  /** Holds each of these domains that isn't here yet, empty. One stays from then on, also when the change that began it comes to nothing: what was written there reads as refused. */
  #holdDomains(records: Iterable<DomainRecord>): void {
    if (this.#rulesAlone) return
    for (const spec of records) {
      const { domain, privacy } = spec, was = this.#domainSpecs.get(domain)
      // Somebody else's word may have begun it, and said otherwise who reads it
      const other = was !== undefined && (domainLabel(was) !== domainLabel(spec) || was.privacy.authorTime !== privacy.authorTime)
      if (was !== undefined && !other) continue
      this.#domainSpecs.set(domain, spec)
      if (this.#ordersCode === null && hasOrder([{ verifier: spec.finality }])) this.#readyOrders().catch(() => undefined)
      this.#engines.set(domain, this.#freshEngine(domain))
      if (other) { this.#dropFolds(domain); this.#scheduleDeferredFold(domain); continue }
      this.#entries.start(domain)
      this.#settledHistory.set(domain, [])
      this.#settledFactIds.set(domain, new Set())
      if (domainsOf(this.#genesis).get(domain) === undefined) this.#store?.putDomain(domain)
      for (const listener of this.#domainListeners) listener(domain)
    }
  }
  /** Holds the domains that the rules have named since this was asked last. */
  #heedDomains(): void {
    const { domainFinality, began } = this.#authorityView!.latest().registers, names = keysChanged(this.#heeded, domainFinality)
    this.#heeded = domainFinality
    this.#holdDomains(began.among(names))
  }
  #heeded: AuthorityRegisters['domainFinality'] | undefined

  /** A session that first restores what its store holds (entries, outbox, authority, keys). */
  static async open(options: LogSessionOptions): Promise<LogSession> {
    // Both compile asynchronously here, never on the first check
    await Promise.all([preloadMLDSA65(), preloadStateTree(), preloadRights(), ...options.orderingKey === undefined ? [] : [ordering()]])
    const session = new LogSession(options)
    if (session.orderingKey !== null) await session.#ordering()
    if (session.#ordersCode !== null) await session.#readyOrders()
    await session.#restore()
    session.keys.keepOwn()
    // A page that loses its connection right after can still write. Nothing waits for this
    Promise.all([authoring(), contentProbe()]).catch(() => undefined)
    const begins = session.#begins
    if (begins !== null) await session.#takeEntries(AUTHORITY_DOMAIN, begins, 'peer', { keys: begins.flatMap(({ keys }) => keys) })
    // What was final before is so from the start
    await session.#members.loaded()
    return session
  }

  #restore(): Promise<void> {
    return restore(this.#persistenceAccess)
  }

  readonly #changeListeners = new Set<(domains: readonly string[], source: LogChangeSource) => void>()
  #changeSource: LogChangeSource = 'local'

  /**
   * Call `listener` with the domains whose state changed and where the change came from (`store`:
   * taken from the device store another session wrote); returns the unsubscribe.
   */
  onChange(listener: (domains: readonly string[], source: LogChangeSource) => void): () => void {
    this.#assertOpen()
    this.#changeListeners.add(listener)
    return () => this.#changeListeners.delete(listener)
  }

  #notifyChange(domains: readonly string[]): void {
    const source = this.#changeSource
    for (const l of this.#changeListeners) {
      try {
        l(domains, source)
      } catch {
        // A listener's failure is its own
      }
    }
  }

  /** Enumerate active bindings without allocating or pinning a snapshot. */
  topicNames(): string[] {
    return [...this.#engines.values()].flatMap(engine => [...engine.topics])
  }

  /** State promised to synchronous raw readers and worker mirrors. */
  mirrorsTopic(name: string): boolean { return this.#residentTopics?.has(name) ?? true }

  /** The domain that `name` is in, whether or not there is such a topic: the nearest name at or above it that begins one, else the root (docs/ONE_TREE.md). */
  domainOf(name: string): string { return this.#authorityView?.domainOf(name) ?? domainsOf(this.#genesis).of(name) }

  /** The domain that the topic `name` is read in: `domainOf`, but for one that stayed in the domain it was made in (`domainWith`). Undefined: there is no such topic. */
  readDomainOf(name: string): string | undefined {
    return this.hasTopic(name) ? this.domainOf(name) : domainWith(name, d => this.#engines.get(d)?.hasTopic(name) === true)
  }

  /** The one domain of a write to all these topics. */
  domainOfAll(topics: readonly string[]): string {
    const domain = this.domainOf(topics[0]!), other = topics.find(topic => this.domainOf(topic) !== domain)
    if (other !== undefined) throw new Error(`CROSS_DOMAIN_WRITE:${topics[0]!},${other}`)
    return domain
  }

  /** Whether this device has read the log's rules, as far as it knows: before that, a name that it doesn't know may well be a topic. */
  get readRules(): boolean { return (this.#authorityView?.size ?? 0) > 0 }

  /** Whether there is a topic `name`: one that is bound or introduced, or that a bound template (`account/*`) makes. */
  hasTopic(name: string): boolean {
    const registers = this.#authorityView?.latest().registers, domain = this.domainOf(name), engine = this.#engines.get(domain), template = templateOf(name, domain)
    return registers?.bindingOf(name) !== undefined || (template !== undefined && registers?.bindingOf(template)?.domain === domain)
      || engine?.hasTopic(name) === true || engine?.instanceTemplate(name) !== undefined
  }

  /** The entries this device holds of `domain`, by id: the rules' stand in their fold. */
  #held(domain: string): ReadonlyMap<string, LogEntry> | undefined { return domain === AUTHORITY_DOMAIN ? this.#authorityView?.entries() : this.#entries.known.get(domain) }
  /** Every domain this device follows, that of the rules first. */
  #allDomains(): string[] { return [AUTHORITY_DOMAIN, ...this.#domainSpecs.keys()] }

  /** The log's domains but that of its rules, each as it began, with their labels. */
  get domains(): readonly DomainRecord[] {
    const began = this.#authorityView?.latest().registers.began
    return [...this.#domainSpecs.values()].filter(({ domain }) => began === undefined || began.get(domain) !== undefined)
  }

  /** Entries authored here and not yet settled by the host. */
  get pendingCount(): number {
    return this.#pendingOutbox.length + this.#changesToSend().length
  }

  /**
   * The group keys this device's own unsettled writes wait for, each group and epoch once. A write
   * to a private domain goes out under the newest key held (`syncWithHostOnce`), and the service takes
   * it only under the group's newest epoch (`EPOCH_ROTATION_REQUIRED`); while this device holds no key for that epoch the write stays
   * queued (`MISSING_GROUP_KEY`, `AWAITING_GROUP_KEY`) until a member seals the key to it.
   */
  get writesAwaitingKeys(): readonly { readonly group: string; readonly epoch: string }[] {
    const out = new Map<string, { readonly group: string; readonly epoch: string }>()
    for (const item of this.#pendingOutbox) {
      const group = domainLabel(this.#domainSpecs.get(item.domain))
      if (group === undefined || group === 'public') continue
      const epoch = this.#authorityView?.latest().registers.groups.get(group)?.currentEpoch
      if (epoch !== undefined && this.getGroupKey(group, epoch) === null) out.set(`${group}@${epoch}`, { group, epoch })
    }
    return [...out.values()]
  }

  /**
   * A domain's final commands in authored order, after `after` and before `before` (`(authorTimeMs,
   * factId)` places), at most `limit`: who wrote each, when, its command parts (decrypted, for a
   * private domain this session holds the key of) and each part's outcome in the final fold (absent
   * until folded). `last`: the last `limit` of them rather than the first (a tail). Places are found
   * by bisection, so a page costs its own commands, not the history before it. One the log withdrew is
   * listed no more, on a device that holds it too: take it back out of a copy made before
   * (`finalCommand` knows it no longer).
   */
  finalCommands(
    name: string,
    { after, before, limit = 100, last = false }: {
      readonly after?: { readonly authorTimeMs: number; readonly factId: string }
      readonly before?: { readonly authorTimeMs: number; readonly factId: string }
      readonly limit?: number
      readonly last?: boolean
    } = {},
  ): readonly SettledCommand[] {
    const domain = this.domainOf(name)
    const history = this.#settledHistory.get(domain)
    if (history === undefined) return []
    /** The first index whose command sorts after `place` (or at it, with `inclusive`). */
    const laned = this.#laneRecord(domain) !== undefined
    const bisect = (place: { readonly authorTimeMs: number; readonly factId: string }, inclusive: boolean): number => {
      if (laned) {
        // A settled order is not by author time: the place is the command itself
        const at = history.findIndex(r => r.factId === place.factId)
        return at < 0 ? (inclusive ? history.length : 0) : inclusive ? at : at + 1
      }
      let lo = 0, hi = history.length
      while (lo < hi) {
        const mid = (lo + hi) >>> 1
        const rec = history[mid]!
        const c = compareAuthored({ t: rec.entry.head.at!, id: rec.factId }, { t: place.authorTimeMs, id: place.factId })
        if (c > 0 || (inclusive && c === 0)) hi = mid
        else lo = mid + 1
      }
      return lo
    }
    const start = after === undefined ? 0 : bisect(after, false)
    const end = before === undefined ? history.length : bisect(before, true)
    const count = Math.max(0, Math.min(limit, end - start))
    const out: SettledCommand[] = []
    for (let i = last ? end - count : start; out.length < count; i++) out.push(this.#describeSettled(domain, history, i))
    return out
  }

  /**
   * The final command entries of a public domain that target this log's fork family,
   * in authored order and exactly as their authors signed them: what another log of the family imports
   * (`importFamilyFacts`) to follow this log or to merge from it. Entries this device verified on pull.
   * Those written here are listed at their author time; those this log imported, at the import's
   * (their place here, so `after` pages through this log's order), with their own id and signature.
   */
  familyFacts(
    name: string,
    { after, limit = 100 }: { readonly after?: { readonly authorTimeMs: number; readonly factId: string }; readonly limit?: number } = {},
  ): readonly FamilyEntry[] {
    const domain = this.domainOf(name)
    const spec = this.#domainSpecs.get(domain)
    if (spec === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    if (domainLabel(spec) !== 'public') throw new Error(`FAMILY_IMPORT_PRIVATE_DOMAIN:${domain}`)
    const history = this.#settledHistory.get(domain) ?? []
    const out: FamilyEntry[] = []
    const listing = ({ factId, entry }: SettledCommandRecord): FamilyEntry | null => {
      const row = this.#entries.rows(domain, factId)[0]
      return row?.entry === undefined ? null : familyListing(entry, row.entry, this.keyOf)
    }
    if (this.#laneRecord(domain) !== undefined) {
      // In the settled order: an entry settled later may be dated earlier, and a page by time would miss it
      const all = history.flatMap(rec => this.contentGone(domain, rec.factId) ? [] : listing(rec) ?? [])
      const start = after === undefined ? 0 : all.findIndex(l => l.factId === after.factId) + 1
      return all.slice(start, start + limit)
    }
    for (const rec of history) {
      const listed = listing(rec)
      if (listed === null) continue
      if (after !== undefined && compareAuthored({ t: listed.authorTimeMs, id: listed.factId }, { t: after.authorTimeMs, id: after.factId }) <= 0) continue
      out.push(listed)
    }
    // An import is listed under the original's id at its own place: put the page in that order
    return out.sort((a, b) => compareAuthored({ t: a.authorTimeMs, id: a.factId }, { t: b.authorTimeMs, id: b.factId })).slice(0, limit)
  }

  /**
   * `familyFacts`, reaching before the domain's checkpoint when the session started from one: the
   * entries the checkpoint stands in for are fetched from the service (a page at a time), each entry's
   * signature checked. They are returned, not folded or kept. After the checkpoint, the local
   * history answers.
   */
  fetchFamilyFacts(
    name: string,
    options: { readonly after?: { readonly authorTimeMs: number; readonly factId: string }; readonly limit?: number } = {},
  ): Promise<readonly FamilyEntry[]> {
    const domain = this.domainOf(name)
    return this.#whileOpen(async () => (await family()).fetchFamilyFacts(this.#familyAccess, domain, options))
  }

  /**
   * Take over command entries of another log of this log's fork family, with their original signatures
   * (a union merge): following a parent, or merging from a copy. A command written in
   * another log enters as an import this device signs now, folded at the import's place under this
   * log's rules for the command's author, once, on every replica alike; so a command final in its
   * own log is never refused here as late. Only `family`-targeted public command entries of this
   * family qualify. An entry this log already holds is admitted once (`known`). An entry is `ok` only
   * when this log keeps it (log-session-family.ts `importFamilyFacts`).
   */
  importFamilyFacts(
    name: string,
    entries: readonly GivenEntry[],
    options?: {
      /**
       * Admit, as this role, each author that does not write here as a member (a copy following its
       * parent's writers; needs `admit`), authored now and so before the imports that follow it.
       */
      readonly admitAuthors?: string
    },
  ): Promise<readonly FamilyImportResult[]> {
    const domain = this.domainOf(name)
    return this.#whileOpen(async () => (await family()).importFamilyFacts(this.#familyAccess, domain, entries, options))
  }

  #describeSettled(domain: string, history: readonly SettledCommandRecord[], i: number): SettledCommand {
    const rec = history[i]!
    const engine = this.#settledEngines.get(domain)
    const folded = engine === undefined ? 0 : engine.applied
    const hidden = this.#authorityView?.hidden(domain, rec.factId) !== undefined
    const { writing, imported } = commandView(rec.entry)
    const credential = credentialOf(writing)
    return {
      domain,
      factId: rec.factId,
      authorHex: writing.by,
      authorTimeMs: rec.entry.head.at,
      ...(credential !== null ? { credentialAccount: credential.accountId } : {}),
      ...(hidden ? { hidden: true as const } : {}),
      ...(imported !== undefined ? { imported } : {}),
      parts: commandParts(writing, hidden, index => i < folded ? engine!.engine.getOutcome(rec.factId, index) : undefined),
    }
  }

  /**
   * The provisional commands of a domain's current fold (not final yet; what it shows on top of
   * the final prefix), in authored order after `after`. Each part carries its outcome in the
   * current fold, which a later-arriving earlier-authored entry can still change.
   */
  provisionalCommands(
    name: string,
    { after }: { readonly after?: { readonly authorTimeMs: number; readonly factId: string } } = {},
  ): readonly SettledCommand[] {
    const domain = this.domainOf(name)
    const live = this.#shownFolds.get(domain)
    const engine = this.#engines.get(domain)
    if (live === undefined || engine === undefined) return []
    const finals = this.#settledFactIds.get(domain)
    const out: SettledCommand[] = []
    for (const entry of live.provisional) {
      const factId = entry.id
      if (finals?.has(factId) === true) continue
      if (after !== undefined && compareAuthored({ t: entry.head.at!, id: factId }, { t: after.authorTimeMs, id: after.factId }) <= 0) continue
      const { writing, imported } = commandView(entry)
      const credential = credentialOf(writing)
      out.push({
        domain,
        factId,
        authorHex: writing.by,
        authorTimeMs: entry.head.at,
        ...(credential !== null ? { credentialAccount: credential.accountId } : {}),
        ...(imported !== undefined ? { imported } : {}),
        parts: commandParts(writing, false, index => engine.getOutcome(factId, index)),
      })
    }
    return out.sort((a, b) => compareAuthored({ t: a.authorTimeMs ?? 0, id: a.factId }, { t: b.authorTimeMs ?? 0, id: b.factId }))
  }

  /** One final entry as `finalCommands` describes it, or undefined if it is not final here. */
  finalCommand(name: string, factId: string): SettledCommand | undefined {
    const domain = this.domainOf(name)
    const history = this.#settledHistory.get(domain)
    if (history === undefined || this.#settledFactIds.get(domain)?.has(factId) !== true) return undefined
    const index = history.findIndex(rec => rec.factId === factId)
    return index < 0 ? undefined : this.#describeSettled(domain, history, index)
  }

  /**
   * The commands a snapshot's domain state folded, in fold order: its final prefix (from the
   * domain's checkpoint, when it started from one), then the provisional entries on top. Each part
   * carries its outcome in that state. Entries this device cannot read are not folded, so not listed.
   */
  foldedCommands(snapshot: LogSessionSnapshot, domain: string): readonly FoldedCommand[] {
    const captured = snapshot.domains.get(domain)
    if (captured === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    const { settled, settledCount, provisional, engine } = captured.folded
    const describe = (factId: string, entry: LogEntry, final: boolean): FoldedCommand => {
      const { writing, imported } = commandView(entry)
      const hidden = this.#authorityView?.hidden(domain, factId) !== undefined
      return {
      domain,
      factId,
      authorHex: writing.by,
      authorTimeMs: entry.head.at,
      operationId: writing.request!.id,
      ...(hidden ? { hidden: true as const } : {}),
      ...(imported !== undefined ? { imported } : {}),
      final,
      parts: commandParts(writing, hidden, index => engine.getOutcome(factId, index)),
      }
    }
    const out: FoldedCommand[] = []
    for (let i = 0; i < settledCount; i++) {
      const rec = settled[i]!
      out.push(describe(rec.factId, rec.entry, true))
    }
    for (const entry of provisional) {
      const id = entry.id
      out.push(describe(id, entry, false))
    }
    return out
  }

  /** The outcome of part `part` of entry `factId` in the domain's final fold. */
  settledOutcome(name: string, factId: string, part: number): CommandOutcomeRecord | undefined {
    const domain = this.domainOf(name)
    return this.#settledEngines.get(domain)?.engine.getOutcome(factId,part)
  }

  /** Under the domain lock, resolve pending steps and run the claimed answers the verification policy picks, before a result leaves (`verifyForRelease`). */
  #verifyForRelease(domain: string, release: 'final' | 'checkpoint' = 'final'): Promise<boolean> {
    return verifyForRelease(this.#derivationAccess, domain, release)
  }

  /**
   * Ask a topic's program against the domain's final state: the fold of every entry at or before the
   * domain's final cut (docs/FINALITY.md), so every replica holding that prefix answers alike and no
   * later entry can change the answer. `cut.throughMs` is the cut; `binding` is the program that
   * answered. `pending` while nothing is final, the final prefix is not folded whole, or the topic
   * has no program there. On the `settled-sequence` lane the state a program starts with is final
   * before the first batch (`#start`).
   */
  async queryFinal(topic: string, input: unknown): Promise<
    | { readonly kind: 'final'; readonly value: unknown; readonly binding: BindRegister; readonly cut: FinalCut }
    | { readonly kind: 'pending'; readonly reason: 'not-folded' | 'prefix-incomplete' | 'topic-not-bound' | 'unverified-claims' }
  > {
    const domain = this.readDomainOf(topic) ?? this.domainOf(topic)
    await this.arrived([domain])
    return this.#atFinal(domain, async ({ engine, position, cut }) => {
      const answer = await this.#answer(engine, domain, topic, input, position)
      return answer === null ? { kind: 'pending', reason: 'topic-not-bound' } as const : { kind: 'final', value: answer.value, binding: answer.program.binding, cut } as const
    })
  }

  /** Runs `read` on the domain's final state, which stands still meanwhile, as `queryFinal` reads it. */
  async #atFinal<T>(domain: string, read: (final: { readonly engine: DomainFoldEngine; readonly count: number; readonly position: number; readonly cut: FinalCut }) => Promise<T>): Promise<T | { readonly kind: 'pending'; readonly reason: 'not-folded' | 'prefix-incomplete' | 'unverified-claims' }> {
    this.#assertOpen()
    // Not under the domain's lock: a wrong checkpoint found on the way folds the domain again
    const final = this.#workedOut(domain)?.finalThroughMs ?? null
    if (final !== null) await this.#coverAuthority([domain], this.#finalPosition(domain, final))
    return this.#withDomainLock(domain, async () => {
      // A final read is what leaves the replica (effects are released from it): nothing in it may
      // rest on a pending step, nor (by default) on a claim this replica has not run. A
      // contradicted one is folded again.
      if (!await this.#verifyForRelease(domain)) return { kind: 'pending', reason: 'unverified-claims' } as const
      const start = this.#start(domain)
      const throughMs = this.#workedOut(domain)?.finalThroughMs ?? start?.throughMs ?? null
      if (throughMs === null) return { kind: 'pending', reason: 'prefix-incomplete' } as const
      const lane = this.#laneRecord(domain)
      const position = start?.authorityMs ?? this.#finalPosition(domain, throughMs)
      if (position < (this.#authorityView?.startsAtMs ?? Number.NEGATIVE_INFINITY)) return { kind: 'pending', reason: 'prefix-incomplete' } as const
      let base = this.#settledEngines.get(domain)
      if (base === undefined) {
        if (!this.#domainSpecs.has(domain) || (this.#settledHistory.get(domain)?.length ?? 0) > 0) return { kind: 'pending', reason: 'not-folded' } as const
        // A domain with no final entry yet: its final prefix is empty (or its checkpoint)
        const withdrawn = this.#withdrawnNow(domain)
        base = { engine: await this.#baseEngine(domain), applied: 0, withdrawn }
        this.#settledEngines.set(domain, base)
      }
      if (base.applied < (this.#settledHistory.get(domain)?.length ?? 0)) return { kind: 'pending', reason: 'not-folded' } as const
      const cut: FinalCut = { throughMs, ...(lane !== undefined && (lane.chain.height > 0 || start !== null) ? { sequence: { height: lane.chain.height, head: lane.chain.head } } : {}) }
      let engine: DomainFoldEngine
      try { engine = await this.#caughtUp(base.engine, domain, throughMs, position) } catch (error) {
        if (error instanceof FoldInterruptedError) return { kind: 'pending', reason: 'not-folded' } as const
        throw error
      }
      return read({ engine, count: base.applied, position, cut })
    })
  }

  /** What the program of `topic` answers to the state in `engine`, as of `position`; null where none runs it. */
  async #answer(engine: DomainFoldEngine, domain: string, topic: string, input: unknown, position: number): Promise<{ readonly value: unknown; readonly program: LogProgram } | null> {
    const hash = engine.programAt(topic), batch = hash === undefined ? undefined : this.#modulePrograms?.get(hash, domain)
    if (isBatch(batch)) return { value: await batch.ask(input, name => engine.batchTopic(name), topic, position), program: batch }
    return this.#answerOfModule(engine, domain, topic, input, position)
  }

  async #answerOfModule(engine: DomainFoldEngine, domain: string, topic: string, input: unknown, position: number): Promise<{ readonly value: unknown; readonly program: LogProgram } | null> {
    const hash = engine.getBinding(topic)
    // A topic that a template makes has none before its first command: its initial state
    const latest = this.#authorityView?.atTime(position).registers.bindingOf(topic)
    const program = hash !== undefined ? this.#modulePrograms?.get(hash, domain)
      : latest !== undefined && latest.domain === domain && this.#modulePrograms !== null ? await this.#programFor(latest) : undefined
    if (program === undefined) return null
    // `#caughtUp` has bound every one there is
    if (isBatch(program)) return null
    await engine.hydrateTopics([topic])
    const states = engine.topicStates(), topicPrograms = engine.topicPrograms()
    if (hash === undefined) {
      states.set(topic, structuredClone(latest!.initialState))
      topicPrograms.set(topic, program.hash)
    }
    const read = this.#programReadContext(engine, topic, { states, topicPrograms, authorityTimeMs: position, finalOnly: true })
    return { value: await this.#faultingIn(read.source, () => program.query(states.get(topic), input, { ...read, shared: true }), read.read), program }
  }

  /** Asks `questions` of the state `ref` of `domain` as a device does that has nothing yet: the parts it reads for them, in that order, and the answers as a picture. */
  async #askFirst(domain: string, ref: StateRef, { positionMs, throughMs }: { readonly positionMs: number; readonly throughMs: number }, questions: readonly PictureQuestion[]): Promise<FirstReads> {
    const parts = new Set<string>(), bound = this.#authorityView!.atTime(positionMs).registers
    const tree = this.#states.alone(domain, ref, hash => { parts.add(hash) })
    try {
      const engine = this.#freshEngine(domain)
      engine.start((await tree.open(ref)).rows)
      await this.#registerStatePrograms(engine, domain)
      // Another domain's topics are in the picture beside its own state
      const own = questions.filter(({ topic }) => bound.bindingOf(topic)?.domain === domain)
      const without = new Set(questions.flatMap(({ topic }) => bound.bindingOf(topic) !== undefined ? [] : [topic]))
      const states = new Map<string, unknown>()
      for (const { topic, input } of own) if (input === undefined) {
        await engine.hydrateTopics([topic])
        states.set(topic, engine.getTopicState(topic))
      }
      const { pictures, gaps } = await takePictures({
        applicationId: this.logId,
        topic: <T>(topic: string) => states.get(topic) as T | undefined,
        topicSource: topic => ({
          domain, root: ref.root, throughMs, program: engine.getBinding(topic) ?? bound.bindingOf(topic)?.programHash ?? null, stateRoot: null, lastOpId: engine.getTopicLastOp(topic),
        }),
        queryMany: async requests => {
          const answers: LogReadViewQueryResult[] = []
          for (const { topic, input = null } of requests) {
            try {
              const answer = await this.#answer(engine, domain, topic, input, positionMs)
              answers.push(answer === null ? { ok: false, code: 'PROGRAM_UNAVAILABLE', message: topic } : { ok: true, value: answer.value })
            } catch (error) {
              perfCount('checkpoint.first-query.failed')
              answers.push({ ok: false, code: 'QUERY_FAILED', message: error instanceof Error ? error.message : String(error) })
            }
          }
          return answers
        },
      }, own, [...without].sort())
      return { parts: [...parts], picture: pictures[0] ?? null, gaps }
    } finally { tree.close() }
  }

  /** Resolve once the session's local writes are durable. */
  async flush(): Promise<void> {
    this.#assertOpen()
    await this.#saveFoldsWhole()
    // One that goes on is saved once it ends. Where others follow without a pause the last isn't waited for
    for (let i = 0; i < 3 && this.#foldingAnew.size + this.#runs.size > 0; i++) {
      await Promise.all([...this.#foldingAnew.values(), ...[...this.#runs.values()].map(run => run.over)])
      await this.#saveFoldsWhole()
    }
    await this.#store?.flush()
  }

  #closing: Promise<void> | null = null
  /** Branches `openBranch` handed out and not closed yet: `close` closes them. */
  readonly #openBranches = new Set<SessionBranchEngine>()

  /** Whether `close` was called: every entry point then throws `SESSION_CLOSED`. */
  get closed(): boolean {
    return this.#closing !== null
  }

  #assertOpen(): void {
    if (this.#closing !== null) throw sessionClosed()
  }

  /** `run()`, or a rejection once closed: for entry points that answer a promise without being `async`. */
  #whileOpen<T>(run: () => Promise<T>): Promise<T> {
    return this.#closing !== null ? Promise.reject(sessionClosed()) : run()
  }

  /**
   * Release what the session holds. It takes no new calls (each then throws `SESSION_CLOSED`), lets
   * the operations already running on a domain finish, ends its foreign export subscriptions at
   * their source services (when online; a source that does not answer within
   * `CLOSE_UNSUBSCRIBE_MS` keeps its own), closes the branches it opened, drops its listeners,
   * derivation tables and engines, then flushes its device store and closes it (the store's bytes
   * stay for `LogSession.open`). It leaves no timer. Calling it again answers the first call's promise.
   */
  close(): Promise<void> {
    if (this.#closing !== null) return this.#closing
    this.#writers?.stopWatching()
    this.#idle?.close()
    this.#declaredContent.close()
    this.#retries.close()
    this.#due.end()
    void this.#checking?.close()
    this.#deferredFoldDomains.clear()
    if (this.#derivations !== null) {
      this.#derivations.clearWarmContinuationInstances?.()
    }
    this.#members.close()
    for (const { end } of [...this.#arriving.values()]) end()
    this.#closing = (async () => {
      // A write or peer ingest started before close is running from its call on (`#startRunning`),
      // though it takes its domain's lock only later: a write once it is signed, with the turn's
      // other writes (`signAuthored`), an ingest once its entries are checked. Wait for every one,
      // then for whatever else holds a domain
      while (this.#running.size > 0) await Promise.all([...this.#running])
      while (this.#domainLocks.size > 0 || this.#runs.size > 0) {
        await Promise.all([...this.#domainLocks.values(), ...[...this.#runs.values()].map(r => r.over)])
      }
      if (this.#pendingLockboxStores.size > 0) await Promise.all([...this.#pendingLockboxStores])
      // This device's own folds are kept with its writes (`#saveFolds`), so a reopen folds only what is new
      await this.#saveFoldsWhole()
      // What was shown and is still being stored: the caller closes the store after this. Where it fails, that is said (`reportFault`), and the next page computes it again
      await this.#modulePrograms?.options.cas.stored()
      for (const branch of [...this.#openBranches]) branch.close()
      this.#openBranches.clear()
      this.#authorityRoots.close()
      this.#changeListeners.clear()
      this.#evidenceListeners.clear()
      this.#peerFactListeners.clear()
      this.#derivationTables.clear()
      this.#derivationAnswers.clear()
      this.#latestAnswers.clear()
      this.#engines.clear()
      this.#settledEngines.clear()
      this.#shownFolds.clear()
      this.#states.close()
      try { await this.#store?.close() } finally { this.#writers?.release() }
    })()
    return this.#closing
  }

  setOnline(online: boolean): void {
    if (online && !this.#online) this.#awayUntil = this.#now()
    this.#online = online
  }

  get online(): boolean {
    return this.#online
  }

  get rewrappedTotal(): number {
    return this.#rewrappedTotal
  }

  get lastBootResponse(): BootResponse | null {
    return this.#at.lastBoot
  }

  getEngine(name = ROOT_TOPIC): DomainFoldEngine {
    const domain = this.domainOf(name)
    this.#assertOpen()
    const eng = this.#engines.get(domain)
    if (!eng) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    return eng
  }

  /** Settled fold engine of `domain` (or undefined before the domain has settled entries). */
  settledEngine(name = ROOT_TOPIC): DomainFoldEngine | undefined {
    const domain = this.domainOf(name)
    this.#assertOpen()
    return this.#settledEngines.get(domain)?.engine
  }
  /** The log's authority as this session folded it from the host (null before the first sync). */
  get authority(): LogAuthorityView | null {
    return this.#authorityView
  }

  #ensureAuthorityView(): LogAuthorityView {
    if (this.#authorityView === null) {
      this.#authorityView = new LogAuthorityView(this.#genesis, id => { this.#noteKnown(AUTHORITY_DOMAIN, id) }, () => this.#shownCheck ?? undefined)
      // Folds made without the log's authority are redone under it
      this.#dropFolds()
    }
    return this.#authorityView
  }

  /** Pull the authority domain's new entries and fold them; returns how many were new. One pull at a time. */
  #pullAuthority(reply?: { readonly from: ServiceCursor; readonly page: PullAfterResponse }, told = false): Promise<number> {
    const asks = !told || !this.#at.atEnd.has(AUTHORITY_DOMAIN)
    // Folded again after the pull has ended: a fold may have to wait for the next one
    return this.#pullAuthorityFacts(reply, told).then(async ({ added, withdrew }) => {
      if (asks) await this.#pullCertificates(AUTHORITY_DOMAIN)
      if (withdrew) await foldWithoutWithdrawn(this.#authorityAccess)
      // Boxes a link or the join's answer brought before the epoch they key was here
      await this.#openHeldPeerLockboxes()
      // Some may have waited for the one who signed them to be known
      if (added > 0) await this.#lookAgain()
      return added
    })
  }

  #pullAuthorityFacts(reply?: { readonly from: ServiceCursor; readonly page: PullAfterResponse }, told = false): ReturnType<typeof pullAuthorityNow> {
    const run = this.#authorityPull.then(() => {
      const current = this.#authorityPosition()
      // A pull that ran while the request was in flight may have advanced either cursor.
      const page = reply !== undefined && reply.from.entries === current.entries && reply.from.votes === current.votes
        ? reply.page : undefined
      return pullAuthorityNow(this.#authorityAccess, page, told)
    })
    this.#authorityPull = run.then(() => undefined, () => undefined)
    return run
  }

  #authorityPull: Promise<void> = Promise.resolve()

  // --- Starting the authority from a root its signers signed ---
  //
  // A device may start the authority from a checkpoint (`installCheckpoints`): the registers under a root that enough of
  // the log's signers signed, by the lists the genesis and the steps since come to. That is checked first and settles it, so
  // a cold boot reads no authority history.
  //
  // The registers at the cut answer for no time before it. A domain that starts earlier here (an
  // older checkpoint, or none) is folded once that history is held (`#coverAuthority`), never before.
  // One this device shows already goes on without it and takes writes: entries dated before the cut
  // wait, and nothing more of it turns final (`#lacksHistory`). A history that comes to other registers shows that those
  // who signed lied: every state under them goes, and all is folded from the start (`wrongRoots`).

  /** The read of the authority's history before its base under way, if any, and the replay it may end in (`#loadAuthorityHistory`). */
  #authorityHistory: Promise<void> | null = null
  /** The read alone: ends when the history is stored, or was not to be had. Waits for no domain. */
  #authorityRead: Promise<boolean> | null = null
  /** The last try to read it failed: a domain that can go on without it does not wait for another. */
  #authorityReadFailed = false
  readonly #historyListeners = new Set<() => void>()
  /** Call `listener` when the authority's history before its checkpoint is here: what couldn't be judged without it can now. */
  onAuthorityHistory(listener: () => void): () => void {
    this.#historyListeners.add(listener)
    return () => { this.#historyListeners.delete(listener) }
  }
  /** The authority being replayed from its history, until it is whole again (`#replayFromHistory`). */
  #authorityReplay: Promise<unknown> | null = null
  /** Domains whose history is being read again after the authority's was: not folded until it is here. */
  readonly #rereading = new Set<string>()
  /** Whether this device shows something of `domain`: folded in this session, or kept since an earlier one. */
  #shows(domain: string): boolean {
    const shown = this.#shownFolds.get(domain)
    return this.#foldSnapshots.has(domain) || (shown !== undefined && shown.settled.length + shown.provisional.length > 0)
  }

  /**
   * What `domain` lacks the authority's history before its checkpoint for: `fold`, to show anything
   * of it, or `finality`: it folds what is dated after that checkpoint, older entries wait
   * (`#waitsThrough`), and none of it is decided.
   */
  #lacksHistory(domain: string): 'fold' | 'finality' | null {
    const from = this.#authorityView?.startsAtMs ?? Number.NEGATIVE_INFINITY
    if (from === Number.NEGATIVE_INFINITY) return null
    const base = this.#checkpointBases.get(domain)
    if (base !== undefined) return base.throughMs < from ? 'fold' : null
    for (const entry of this.#entries.known.get(domain)?.values() ?? []) if (entry.head.at! <= from) return this.#shows(domain) ? 'finality' : 'fold'
    // Decided from its first statement on, by whoever held a signer's role then, or was there
    const byState = (policy: ResolvedSettlement | null): boolean => policy !== null && (policy.roles.length > 0 || policy.oneLiarIn !== null)
    return !this.#heldForCheckpoint.has(domain) && this.#finalityBindings(domain).some(b => byState(settlementOf(b.verifier))) ? 'finality' : null
  }

  /** Entries of `domain` dated at or before this time wait for the authority's history: they are held, and not folded. */
  #waitsThrough(domain: string): number {
    return this.#checkpointBases.has(domain) || this.#lacksHistory(domain) !== 'finality' ? Number.NEGATIVE_INFINITY : this.#authorityView!.startsAtMs
  }

  /**
   * Have the authority answer from `fromMs` on, and for all of `domains`: its history is loaded
   * where its checkpoint is newer. Throws `AUTHORITY_HISTORY_UNAVAILABLE` when nobody gives it.
   */
  async #coverAuthority(domains: Iterable<string> = this.#domainSpecs.keys(), fromMs = Number.POSITIVE_INFINITY): Promise<void> {
    await this.#authorityReplay
    if (fromMs >= (this.#authorityView?.startsAtMs ?? Number.NEGATIVE_INFINITY) && [...domains].every(d => this.#lacksHistory(d) === null)) return
    try { await this.#loadAuthorityHistory() }
    catch (cause) { throw new Error(`AUTHORITY_HISTORY_UNAVAILABLE: ${errorMessage(cause)}`, { cause }) }
  }

  /** Load the authority's history through its base (one load at a time) and check that it makes the base. */
  #loadAuthorityHistory(): Promise<void> {
    if (this.#authorityHistory !== null) return this.#authorityHistory
    const read = this.#authorityRead = authorityHistory().then(({ loadHistory }) => loadHistory(this.#historyAccess))
    void read.then(() => { this.#authorityReadFailed = false }, () => { this.#authorityReadFailed = true })
    const run: Promise<void> = this.#authorityHistory = read.then(wrong => {
      if (!wrong) return undefined
      const { cut, stateRoot, signedBy } = this.#checkpointBases.get(AUTHORITY_DOMAIN)!
      this.#noteWrongRoot({ domain: AUTHORITY_DOMAIN, ...cut, stateRoot, signedBy: signedBy ?? [] })
      return this.#replayFromHistory()
    })
      .finally(() => { if (this.#authorityHistory === run) this.#authorityHistory = null })
    return run
  }

  /**
   * Before `domain` stores its first entries from before the authority's checkpoint: the history that
   * judges them. Writes go to the store in order, so whatever a reopened device finds of the domain
   * it can fold, wherever the store stopped (full, or the device switched off).
   */
  async #storeHistoryFirst(domain: string, times: Iterable<number>): Promise<void> {
    const from = this.#authorityView?.startsAtMs ?? Number.NEGATIVE_INFINITY
    if (from === Number.NEGATIVE_INFINITY || this.#store === null || !this.#online || domain === AUTHORITY_DOMAIN || this.#checkpointBases.has(domain)) return
    if (![...times].some(t => t <= from) || [...this.#entries.known.get(domain)?.values() ?? []].some(f => f.head.at! <= from)) return
    this.#loadAuthorityHistory().catch(() => undefined)
    // Without it they are stored all the same, and wait
    await this.#authorityRead?.catch(() => undefined)
  }

  /**
   * Drop every checkpoint base (the authority's, and each domain's, trusted under it) and read
   * the history again: the authority from the genesis, each domain from the start the service
   * still keeps, then fold every domain again. Entries held past the cuts stay held.
   */
  async #replayFromHistory(): Promise<void> {
    perfCount('session.checkpoint.authority.wrong')
    for (const domain of [...this.#startedOwn.keys()]) await this.holdEarlier(domain)
    const domains = [...this.#checkpointBases.keys()]
    // First of all, and of domains without a base too: their entries were judged by its registers
    this.#dropFolds()
    this.#foldSnapshots.clear()
    for (const domain of this.#domainSpecs.keys()) this.#store?.dropFoldSnapshot(domain)
    for (const domain of domains) this.#dropBase(domain)
    // The authority entries held past the cut were checked when taken; the rest come with the pull
    const held = this.#entries.of(AUTHORITY_DOMAIN)
    this.#authorityView = null
    this.#ensureAuthorityView().ingest(held)
    const replay = this.#pullAuthorityFacts()
    const over = this.#authorityReplay = replay.catch(() => undefined).then(() => { if (this.#authorityReplay === over) this.#authorityReplay = null })
    if ((await replay).withdrew) await foldWithoutWithdrawn(this.#authorityAccess)
    for (const domain of domains) if (domain !== AUTHORITY_DOMAIN && this.#domainSpecs.has(domain)) await this.#pullDomain(domain)
    for (const domain of this.#domainSpecs.keys()) await this.#rebuildDomainEngine(domain)
    this.#notifyChange([...this.#domainSpecs.keys()])
  }

  /** Read `domain` from its start again, and no more from the checkpoint it started at. */
  #dropBase(domain: string): void {
    if (domain !== AUTHORITY_DOMAIN && this.host !== null) this.#rereading.add(domain)
    if ((this.#checkpointBases.get(domain)?.log.chain ?? null) !== null) {
      this.#lanes.startAt(domain, null)
      this.#lanePositions.delete(domain)
    }
    this.#checkpointBases.delete(domain)
    this.#at.cursors.delete(domain)
    this.#at.voteCursors.delete(domain)
    this.#startVotes(domain, undefined)
    this.#cutReached.delete(domain)
    this.#decisions.delete(domain)
    this.#store?.dropCheckpointBase(domain)
  }

  /** This device's authority submissions under way, each until the pull that brings it back in ended. */
  readonly #authorityWrites = new Set<Promise<unknown>>()

  #trackAuthorityWrite<T>(write: Promise<T>): Promise<T> {
    const settled = write.then(() => undefined, () => undefined)
    this.#authorityWrites.add(settled)
    void settled.then(() => { this.#authorityWrites.delete(settled) })
    return write
  }

  /**
   * Resolves once this device's authority submissions and authority pulls under way have ended:
   * the entries they bring in are then held (`holdsTag`). A change notice can arrive while its own
   * write is still coming back; this says when to look again.
   */
  async ownWritesSettled(): Promise<void> {
    await Promise.all([...this.#authorityWrites])
    await this.#authorityPull
  }

  #authorityCursor(): ServiceCursor & LogReader {
    return { ...this.#authorityPosition(), ...this.#reader(AUTHORITY_DOMAIN) }
  }

  #authorityPosition(): ServiceCursor {
    return { entries: this.#at.cursors.get(AUTHORITY_DOMAIN) ?? '', votes: this.#at.voteCursors.get(AUTHORITY_DOMAIN) ?? '' }
  }

  #pullAfterAuthorityWrite(from: ServiceCursor, result: Extract<SubmitEntryResult, { ok: true }>): Promise<number> {
    const page = result.page === undefined ? undefined : this.#withOwn(AUTHORITY_DOMAIN, result.page, [])
    // A complete page must cover the write it came back with. Without one (the host could not read it), pull.
    return this.#pullAuthority(page !== undefined && (page.more || page.entries.some(({ copy }) => copy === result.entry.copy))
      ? { from, page } : undefined)
  }

  /** The domains where `response` starts from a signed state that lies ahead of all this device has: install it with `rebase`. */
  signedAhead(response: BootResponse): readonly string[] {
    return Object.entries(response.bestCheckpoints).flatMap(([domain, best]) => domain !== AUTHORITY_DOMAIN && best?.bundle !== undefined && response.votes[domain] !== undefined &&
      this.#at.cursors.has(domain) && this.#domainSpecs.has(domain) && best.throughMs > (this.finality(domain).finalThroughMs ?? Number.NEGATIVE_INFINITY) ? [domain] : [])
  }

  /** Domains this device fell behind the service's kept history on: install a newer checkpoint with `rebase`. */
  prunedBehind(): readonly string[] {
    // A batch waits for an entry whose content the log hid since: nobody hands that out any more
    for (const domain of this.#domainSpecs.keys()) {
      const waiting = this.#laneRecord(domain)?.waiting
      if (waiting?.kind === 'facts' && waiting.missing.some(id => this.#authorityView?.hidden(domain, id) !== undefined)) this.#at.prunedBehind.add(domain)
    }
    return [...this.#at.prunedBehind]
  }

  /**
   * Whether `domain` began at a checkpoint and waits for content. Its state may be the only one that names it: once the log has a newer checkpoint,
   * nobody keeps what the older one alone named, so this device begins again at the newer one if there is one.
   */
  lacksContent(domain: string): boolean { return this.#checkpointBases.has(domain) && this.interruptedFolds.get(domain)?.reason === 'missing-content' }

  /** Whether nobody hands out the content of the entry or entry `id` of `domain` any more: the log withdrew it or hid its content. */
  contentGone(domain: string, id: string): boolean {
    const view = this.#authorityView, registers = view?.latest().registers
    if (view === null || registers === undefined || registers.withdrawn.size + registers.hidden.size === 0) return false
    return [id, ...this.#entries.outerIds(domain, id)].some(id => view.withdrawn(domain, id) || view.hidden(domain, id) !== undefined)
  }

  /** Whether the checkpoint `domain` started from stands for the batch at `height` (0: for all that settled before the domain had an order). */
  #baseCovers(domain: string, height: number): boolean {
    return (this.#checkpointBases.get(domain)?.height ?? 0) >= Math.max(height, 1)
  }

  /** The height of the last batch a hidden entry of `domain` settled in, or null: a checkpoint past it is what a new device needs. */
  hiddenThrough(domain: string): number | null {
    let through: number | null = null
    const hidden = this.#authorityView?.latest().registers.hidden
    if (hidden !== undefined) for (const id of factsNamedIn(hidden, domain)) through = Math.max(through ?? 0, hidden.get(domainFactKey(domain, id))!)
    return through
  }

  /**
   * Whether new readers of `domain` wait for a checkpoint past the content the log hid: neither the
   * one this device started from stands for it, nor one at `height`, nor one cut at `throughMs`.
   */
  hiddenPast(domain: string, height: number, throughMs: number): boolean {
    const hidden = this.hiddenThrough(domain)
    if (hidden === null || this.#baseCovers(domain, hidden) || height >= Math.max(hidden, 1)) return false
    const settledMs = hidden === 0 ? this.#laneSegments(domain)?.find(s => s.lane === 'settled-sequence')?.from
      : this.sequenceCertificates(domain).find(c => c.batch.height === hidden)?.batch.atMs
    return settledMs !== undefined && throughMs < settledMs
  }

  /**
   * Entries of domains that hide their authors which the log withdrew or hid, and of which this device knows an id that
   * was not named: a writer seals its entry again after a rotation, and what is around it has another id then. With the height a
   * hidden one settled in.
   */
  entriesToForget(): readonly { readonly domain: string; readonly ids: readonly string[]; readonly height?: number }[] {
    const out: { domain: string; ids: readonly string[]; height?: number }[] = []
    const registers = this.#authorityView?.latest().registers
    if (registers === undefined || registers.withdrawn.size + registers.hidden.size === 0) return out
    for (const domain of this.#domainSpecs.keys()) for (const keys of [registers.withdrawn, registers.hidden]) {
      for (const id of factsNamedIn(keys, domain)) {
        const ids = (this.#entries.known.get(domain)?.has(id) === true ? this.#entries.outerIds(domain, id) : []).filter(e => !keys.has(domainFactKey(domain, e)))
        const height = keys === registers.hidden ? registers.hidden.get(domainFactKey(domain, id)) : undefined
        if (ids.length > 0) out.push({ domain, ids, ...(height !== undefined ? { height } : {}) })
      }
    }
    return out
  }

  /** Whether `domain` settles in batches, or did for a time (`settled-sequence`): nobody takes an entry out of it. */
  settlesBatches(domain: string): boolean {
    return this.#laneSegments(domain) !== null
  }

  /** The domain this device holds the entry `factId` in, and every id it is known by there. */
  heldAs(factId: string): { readonly domain: string; readonly ids: readonly string[] } | undefined {
    for (const [domain, facts] of this.#entries.known) if (facts.has(factId)) return { domain, ids: this.#entries.outerIds(domain, factId) }
    return undefined
  }

  /** The sealings of those of `ids` that this device holds, for a withdrawal to name (`WithdrawnSealings`); none in a public domain. */
  withdrawnSealings(domain: string, ids: readonly string[]): readonly WithdrawnSealings[] {
    const found = new Map<string, Set<string>>(), asked = new Set(ids)
    for (const known of this.#entries.known.get(domain)?.keys() ?? []) for (const { id, entry } of this.#entries.rows(domain, known)) {
      const sent = entry === undefined || !asked.has(id) ? null : decodeAnyEntry(entry)
      if (sent !== null && 'sealing' in sent) found.set(id, (found.get(id) ?? new Set()).add(bytesToHex(sealingDigest(sent.sealing))))
    }
    return [...found].map(([factId, digests]) => ({ factId, digests: [...digests].sort().slice(0, MAX_WITHDRAWN_SEALINGS) })).sort((a, b) => a.factId < b.factId ? -1 : 1)
  }

  /**
   * What a withdrawal shows of those of `ids` that this device holds and that counted once (`WithdrawnRequest`), so that no second try counts.
   * One that is known to be refused counted for nothing.
   */
  async withdrawnRequests(domain: string, ids: readonly string[]): Promise<readonly WithdrawnRequest[]> {
    const label = domainLabel(this.#specOf(domain)), engine = this.#engines.get(domain)?.ahead, out: WithdrawnRequest[] = []
    const asked = ids.filter(id => this.#entries.known.get(domain)?.get(id)?.request?.ends !== undefined && engine?.getOutcome(id, 0)?.status !== 'rejected')
    if (asked.length === 0) return out
    const newest = label === undefined || label === 'public' ? null : this.getGroupKey(label), shown = new Set<string>()
    for (const opened of await this.#entries.opened(domain, new Set(asked))) {
      const { entry, id } = readOpened(this.logId, domain, opened), hex = bytesToHex(id), request = showRequest(entry, 'credential')
      if (shown.has(hex) || !asked.includes(hex) || readShownRequest(id, request) === null) continue
      if (label !== 'public' && newest === null) throw new Error(`KEY_MISSING: no key to seal the request of ${hex} for ${domain}`)
      shown.add(hex)
      out.push({ factId: hex, shown: newest === null ? request : await sealFor(label!, newest.key, request, requestOf(id)) })
    }
    return out.sort((a, b) => a.factId < b.factId ? -1 : 1)
  }

  /** Where `domain`'s order settled the entry known by `ids`: its batch's height, 0 before the order began; undefined: not settled, or behind this device's checkpoint. */
  settledHeight(domain: string, ids: readonly string[]): number | undefined {
    if (this.#settledFactIds.get(domain)?.has(ids[0]!) !== true) return undefined
    return this.sequenceCertificates(domain).find(c => c.batch.ids.some(id => ids.includes(id)))?.batch.height ?? (this.#checkpointBases.get(domain)?.height === undefined ? 0 : undefined)
  }

  /**
   * Every entry this device holds for `domain`, in clear and with its signers' whole keys (the
   * authority domain's entries too), or `null` when the device lacks the domain's earlier history:
   * it started the domain from a checkpoint, fell behind pruned history, or has not read the
   * earlier entries from its store yet (`holdEarlier`).
   */
  heldEntries(domain: string): readonly WholeEntry[] | null {
    this.#assertOpen()
    const whole = (entries: Iterable<LogEntry>): WholeEntry[] => [...entries].map(entry => {
      return { ...shownOpenly(this.#rowOf(domain, entry.id)), keys: wholeKeys(namedIn(entry), this.keyOf), said: entry }
    })
    if (domain === AUTHORITY_DOMAIN) return whole(this.#authorityView?.entries().values() ?? [])
    const known = this.#entries.known.get(domain)
    if (known === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    if (this.#checkpointBases.has(domain) || this.#at.prunedBehind.has(domain)) return null
    return whole(known.values())
  }

  /** Domains whose checkpoint base was made before the log's latest withdrawal (`#foldWithoutWithdrawn`). */
  readonly #checkpointStale = new Set<string>()

  /** Whether `domain` started from a checkpoint that still holds entries the log withdrew since. */
  checkpointStale(domain: string): boolean {
    return this.#checkpointStale.has(domain)
  }

  /** Domains whose bindings wait for the boot answer's checkpoint (`bootFromHost`): `#applyNewBindings` skips them. */
  readonly #bindingsAfterCheckpoint = new Set<string>()

  /** Domains whose state a checkpoint is bringing, until it is here or was refused (`arrived`). */
  readonly #arriving = new Map<string, { readonly done: Promise<void>; readonly end: () => void }>()

  /** A checkpoint is bringing `domains`: each until it is here (`catchUpFromBoot`), and all until the answer is called. */
  #bringing(domains: readonly string[]): () => void {
    const ends = domains.map(domain => {
      let resolve!: () => void
      const done = new Promise<void>(ok => { resolve = ok })
      const coming = { done, end: () => { if (this.#arriving.get(domain) === coming) this.#arriving.delete(domain); resolve() } }
      this.#arriving.set(domain, coming)
      return coming.end
    })
    return () => { for (const end of ends) end() }
  }

  /**
   * Ends when no checkpoint is on its way for `domains` any more. A device that is new to a domain holds nothing of it until then, or only what it wrote itself:
   * whoever asks what a topic says waits for this, for an answer from that would be wrong. Sending and `captureSnapshot` don't wait.
   */
  async arrived(domains: Iterable<string>, signal?: AbortSignal): Promise<void> {
    for (const domain of domains) for (let coming = this.#arriving.get(domain); coming !== undefined; coming = this.#arriving.get(domain)) {
      signal?.throwIfAborted()
      let stop: (() => void) | undefined
      try {
        await Promise.race([coming.done, ...signal === undefined ? [] : [new Promise<void>(end => { stop = end; signal.addEventListener('abort', stop, { once: true }) })]])
      } finally { if (stop !== undefined) signal!.removeEventListener('abort', stop) }
      signal?.throwIfAborted()
      this.#assertOpen()
    }
  }

  /**
   * Whether `domain`'s bindings wait for the checkpoint this boot is installing, whose bundle
   * carries their programs: fetch nothing of them meanwhile (`onBindings` runs again once they bind).
   */
  bindingsAwaitCheckpoint(domain: string): boolean {
    return this.#bindingsAfterCheckpoint.has(domain)
  }

  /** Bind topics the authority bound since: their programs and initial states are readable at once. */
  async #applyNewBindings(): Promise<void> {
    if (this.#authorityView === null || this.#modulePrograms === null) return
    const changed: string[] = []
    for (const [domain, engine] of this.#engines) {
      // A fold going on takes the latest bindings at its end
      if (this.#runs.has(domain)) continue
      if (this.#bindingsAfterCheckpoint.has(domain)) continue
      const before = engine.topicPrograms()
      try { await this.#syncBindings(engine, domain, Number.MAX_SAFE_INTEGER) }
      catch (err) {
        if (!(err instanceof FoldInterruptedError)) throw err
        this.#setInterruption(domain, err)
        continue
      }
      if (engine.topicPrograms().changedSince(before).next().done !== true) changed.push(domain)
    }
    if (changed.length > 0) this.#notifyChange(changed)
  }

  /**
   * Bring an engine's bindings to the log's on-log bindings at authority height `height`: each
   * topic bound in this domain runs its pinned module (fetched from the host when absent).
   */
  async #syncBindings(engine: DomainFoldEngine, domain: string, cutTimeMs: number, programs = this.#modulePrograms, restoring = false): Promise<void> {
    if (this.#authorityView === null) return
    const since = this.#authorityView.boundSince(domain)
    const last = engine.broughtTo as BroughtTo | undefined
    // When each topic is first bound, bound by `cutTimeMs` or later: a command dated before it is
    // refused alike in a live fold (bound now) and a settled one (not bound yet at that entry). A device without programs has to know that it can't tell
    if (last?.since !== since) for (const [topic, ms] of since) {
      if (engine.boundSince(topic) !== ms) engine.setBoundSince(topic, ms)
    }
    if (programs === null) return
    const bindingsAtCut = this.#bindingsAt(cutTimeMs)
    // Brought there before: only a topic that runs another program since can need anything
    const asBefore = last !== undefined && last.bindings === bindingsAtCut && last.programs === programs
    const pending = [...asBefore ? bindingsOf(engine.topicPrograms().changedSince(last.ran), domain, bindingsAtCut) : bindingsAtCut.values()].filter(b =>
      b.domain === domain && needsBindingSync(engine, b))
    const exact = pending.length === 0 ? new Set<string>() : exactNames(bindingsAtCut.values())
    // Coalesce cold module reads. Registration and migrations still run in binding order.
    // On partial availability let programFor attribute the interruption to the right topic.
    const begins = (binding: BindRegister): boolean => !restoring && binding.interpreterRef === BATCH_INTERPRETER_REF && binding.topics.every(topic => engine.getBinding(topic) === undefined)
    if (pending.length > 1 || pending.some(begins)) {
      const missing = new Set<string>()
      for (const binding of pending) for (const hash of await programs.missing(binding, begins(binding))) missing.add(hash)
      if (missing.size > 0) await this.#fetchBound([...missing]).catch(() => undefined)
    }
    for (const b of pending) {
      const program = await this.#programFor(b, programs)
      if (!engine.hasProgram(program.hash)) engine.registerProgram(program)
      // What each topic and each name with a star runs comes with the state
      if (restoring) continue
      try { await syncBinding(engine, b, programs, exact, binding => this.#programFor(binding, programs)) }
      catch (cause) {
        if (b.takes === undefined || cause instanceof FoldInterruptedError) throw cause
        throw new FoldInterruptedError({ reason: 'host-fault', detail: 'BIND_MIGRATION_FAILED:' + b.topics[0]!, cause })
      }
    }
    if (!restoring) engine.broughtTo = { bindings: bindingsAtCut, since, programs, ran: engine.topicPrograms() } satisfies BroughtTo
  }

  /** Whether something was bound in `domain` by `atMs` that `engine` doesn't run yet: a fold does that at the next fact only. */
  #lagsBehind(engine: DomainFoldEngine, domain: string, atMs: number): boolean {
    return [...this.#bindingsAt(atMs).values()].some(b => b.domain === domain && needsBindingSync(engine, b))
  }

  /**
   * `engine`, or a copy that runs what was bound by `atMs`. A state that is written down or read for `atMs` is the one there, whoever folded it and
   * whenever: each device comes to the same root, and who starts from there takes every change until then for tried (`#startFrom`).
   */
  async #caughtUp(engine: DomainFoldEngine, domain: string, throughMs: number, atMs: number): Promise<DomainFoldEngine> {
    const last = this.#settledHistory.get(domain)?.findLast(r => r.entry.head.at! <= throughMs)
    const marks = (await this.#marksAfter(domain, last && rowOf(last.entry))).filter(row => row.entry.head.at! <= throughMs)
    if (marks.length === 0 && !this.#lagsBehind(engine, domain, atMs)) return engine
    const copy = engine.clone()
    if (marks.length > 0) await copy.fold(marks)
    await this.#syncBindings(copy, domain, atMs)
    return copy
  }

  /** What the withdrawals of a domain show, as entries. None goes, so their count says whether there are more now; so do the keys that this device has. */
  readonly #withdrawnRequests = new Map<string, { readonly count: number; readonly keys: number; readonly rows: readonly LogEntry[] }>()

  /**
   * The entries that counted once and were withdrawn with their request shown: they leave their mark at their own place, whoever has them or not
   * (docs/ENTRY_FORMAT.md §3). In a private domain the request is sealed: what is wrong inside counts for nobody. The fold waits for a key that
   * this device is still to get.
   */
  async #requestsKept(domain: string): Promise<readonly LogEntry[]> {
    const from = this.#authorityView?.latest().registers.withdrawnRequests
    if (from === undefined || from.size === 0) return []
    const label = domainLabel(this.#domainSpecs.get(domain)), keys = label === undefined || label === 'public' ? 0 : this.#groupKeys.get(label)?.size ?? 0
    const known = this.#withdrawnRequests.get(domain)
    if (known?.count === from.size && known.keys === keys) return known.rows
    const rows: LogEntry[] = []
    for (const id of factsNamedIn(from, domain)) {
      const shown = from.get(domainFactKey(domain, id))!
      let open = shown instanceof Uint8Array ? shown : null
      if (!(shown instanceof Uint8Array)) {
        const epoch = bytesToHex(shown.epoch), key = label === undefined ? null : this.getGroupKey(label, epoch)
        if (key === null) {
          // Somebody who may not read the domain any more keeps what they have
          const at = this.#authorityView!.latest()
          if (label === undefined || !groupAdmits(authorityGenesisOf(this.#genesis), at.registers, label, this.identity.id, Math.max(this.nowMs(), at.timeMs + 1))) continue
          throw new FoldInterruptedError({ reason: 'key-missing', key: { group: label, epoch }, detail: `a withdrawn request of ${domain}` })
        }
        open = await openSealing({ sealing: shown }, requestOf(hexToBytes(id)), key.key)
      }
      const entry = open === null ? null : readShownRequest(hexToBytes(id), open)
      if (entry !== null && bytesToHex(entry.head.log) === this.logId && entry.head.domain === domain) rows.push(entry)
    }
    rows.sort((a, b) => compareAuthored(rowOf(a), rowOf(b)))
    this.#withdrawnRequests.set(domain, { count: from.size, keys, rows })
    return rows
  }

  /** Those of them that stand after `after`, the last entry that a fold has, or after what the domain starts from where it has none. */
  async #marksAfter(domain: string, after: FoldItem | undefined): Promise<FoldRow[]> {
    const kept = await this.#requestsKept(domain)
    if (kept.length === 0) return []
    const from = this.#checkpointBases.get(domain)?.throughMs ?? Number.NEGATIVE_INFINITY
    return kept.filter(entry => after === undefined ? entry.head.at! > from : compareAuthored(rowOf(entry), after) > 0)
      .map((entry): FoldRow => ({ ...this.#trialOf(domain, entry, { position: entry.head.at! }), withdrawn: true }))
  }

  /** Whether one of them stands after `after` and no later than `through`, or that isn't known yet. */
  #marksBetween(domain: string, after: FoldItem | undefined, through: { readonly t: number; readonly id: string }): boolean {
    const count = this.#authorityView?.latest().registers.withdrawnRequests.size ?? 0, known = this.#withdrawnRequests.get(domain)
    if (count === 0) return false
    return known?.count !== count || known.rows.some(entry => (after === undefined || compareAuthored(rowOf(entry), after) > 0) && compareAuthored(rowOf(entry), through) <= 0)
  }

  async #programFor(b: BindRegister, programs = this.#modulePrograms!): Promise<LogProgram> {
    const missing = await programs.missing(b)
    if (missing.length > 0) {
      try { await this.#fetchBound(missing) }
      catch (cause) {
        if (b.takes === undefined) throw cause
        throw new FoldInterruptedError({ reason: 'missing-content', missing, detail: 'BIND_CONTENT_MISSING:' + b.topics[0]!, cause })
      }
      const absent = await programs.missing(b)
      if (absent.length) throw new FoldInterruptedError({ reason: 'missing-content', missing: absent, detail: 'BIND_CONTENT_MISSING:' + b.topics[0]! })
    }
    // Without the group's key it can't be known what it runs, and nothing runs it: with one its first call asks again
    if (this.#runOf(b) === undefined) await this.#opens(b).catch((error: unknown) => { if (!(error instanceof FoldInterruptedError) || error.reason !== 'key-missing') throw error })
    try { return await programs.prepare(b) } catch (cause) {
      throw cause instanceof FoldInterruptedError ? cause : new FoldInterruptedError({ reason: 'missing-content', missing: contentResourceHashes([b.module]), detail: 'BATCH_PROGRAM_MISSING:' + b.topics[0]!, cause })
    }
  }

  /** What a fold runs for what is dated `atMs`; for `MAX_SAFE_INTEGER`, what is bound and holds now. */
  #bindingsAt(atMs: number): ReadonlyMap<string, BindRegister> { return this.#authorityView?.bindings(atMs, atMs === Number.MAX_SAFE_INTEGER ? this.#now() : atMs) ?? NO_BINDINGS }

  /**
   * The log's on-log bindings as this session's authority view holds them now (empty before it has one). In a private domain content that
   * the binding names by its sealed copy stands here by its own hash, once this device opened it.
   */
  bindings(): readonly BindRegister[] {
    this.#assertOpen()
    return this.#authorityView === null ? [] : [...this.#authorityView.bindings(Number.MAX_SAFE_INTEGER).values()].map(b => this.#runOf(b) ?? b)
  }

  /** The program a topic runs now, when it is bound on-log to a module. */
  programOf(topic: string): LogProgram | undefined {
    const domain = this.domainOf(topic), hash = this.#engines.get(domain)?.programAt(topic)
    return hash === undefined ? undefined : this.#modulePrograms?.get(hash, domain)
  }

  /** The domains' states as trees, and where their parts are. */
  readonly #states = new DomainStates({
    logId: () => this.logId,
    domains: () => this.#domainSpecs.keys(),
    keptParts: domain => this.#store?.keptParts(domain),
    epochAt: (domain, atMs) => this.#epochAt(domain, atMs),
    epochs: domain => {
      const label = domainLabel(this.#domainSpecs.get(domain))
      return label === undefined || label === 'public' ? null : this.#authorityView?.latest().registers.groups.get(label)?.epochs ?? new Map()
    },
    epochKey: (domain, number) => {
      const label = domainLabel(this.#domainSpecs.get(domain)) ?? 'public', epoch = this.#epochNumbered(label, number)
      return epoch === undefined ? undefined : this.getGroupKey(label, epoch)?.key
    },
    cas: () => this.#modulePrograms?.options.cas,
    hostHolds: hash => this.#at.holds.has(hash),
    fetchContent: hashes => this.fetchContent(hashes),
    entries: () => this.#entries.known,
    labelOf: domain => domain === AUTHORITY_DOMAIN ? 'public' : domainLabel(this.#domainSpecs.get(domain)),
    bindings: () => [...this.#authorityView?.bindings(Number.MAX_SAFE_INTEGER).values() ?? []],
    openStates: () => [...this.#engines.values()].filter(({ label }) => label === 'public').map(engine => engine.topicStates()),
    fetchOpen: (...asked) => this.#fetchOpen(...asked),
    fetchNodes: async hashes => {
      // Into a store of its own: the parts are kept with the domain's others
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      let cause: unknown
      await this.#fetchOpen(cas, hashes, false).catch((error: unknown) => { cause = error })
      return Promise.all(hashes.map(async hash => {
        const node = await cas.get(hash, 'public')
        // Also where the connection failed: a fold that needs it waits for this node
        if (node === null) throw Object.assign(new CasMissingNodeError(hash, 'public'), { cause })
        return node
      }))
    },
  })

  /** Asks the service for those of `hashes` whose names it knows. The others count as absent. */
  #askContentNamed(hashes: readonly string[]): Promise<ContentAnswer> {
    return this.#states.askNamed(hashes, names => this.#getContentOnce(names))
  }

  readonly #bindingsRoots = new Map<string, { readonly programs: SharedMap<string>; readonly root: string }>()

  /** The digest of what each topic of a domain runs, made anew when one runs another program. */
  #bindingsRootOf(engine: DomainFoldEngine): string {
    const programs = engine.topicPrograms(), last = this.#bindingsRoots.get(engine.domain)
    if (last !== undefined && programs.changedSince(last.programs).next().done === true) return last.root
    const root = bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/bindings/v2', engine.domain, [...programs]])))
    this.#bindingsRoots.set(engine.domain, { programs, root })
    return root
  }

  /** The commitments of `engines` (the live ones by default) and the authority as of `grantsAtMs`. */
  #computeCommitmentParts(engines: ReadonlyMap<string, DomainFoldEngine> = this.#engines, grantsAtMs = Number.MAX_SAFE_INTEGER): {
    readonly authorityRoot: string | null
    readonly bindingsRoot: string
    readonly stateRoot: string
  } {
    const rootEntries: Array<[string, string]> = []
    const bindingEntries: Array<[string, string]> = []
    for (const [domain, engine] of [...engines.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      rootEntries.push([domain, bytesToHex(this.#states.root(domain, engine.whole.rows(), grantsAtMs))])
      bindingEntries.push([domain, this.#bindingsRootOf(engine)])
    }
    const bindingsRoot = bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/bindings/v2', bindingEntries])))
    const view = this.#authorityView, whoMay = view?.whoMay(grantsAtMs)
    // Everybody who is in, with their words on the page
    const authorityRoot = whoMay === undefined
      ? null
      : bytesToHex(sha256Sync(encodeKernelCbor([
          'chronolog/authority-cut/v2',
          view!.members(grantsAtMs).map(who => [who, [...whoMay.words(who, PAGE)].sort()]),
        ])))
    const stateRoot = bytesToHex(sha256Sync(encodeKernelCbor([
      'chronolog/session-state/v2',
      rootEntries,
      authorityRoot,
      bindingsRoot,
      [],
    ])))
    return {
      authorityRoot,
      bindingsRoot,
      stateRoot,
    }
  }

  // ── Checkpoints: a domain's settled state as data, so a reader starts from it, not from genesis ──

  /** The published checkpoint a domain started from, if it did. */
  checkpointBaseOf(domain: string) {
    const base = this.#publishedBase(domain)
    if (base) return { throughMs: base.throughMs, entryCount: base.authority?.entryCount ?? base.log.count, withdrawn: base.withdrawn }
  }

  /** The time of the state this session starts `domain` from, a published one or its own (-1: from the genesis). It holds what is dated later (`holdEarlier`). */
  startsAfter(domain: string): number { return this.#checkpointBases.get(domain)?.throughMs ?? -1 }

  /**
   * How many of `domain`'s votes a checkpoint at `cut` would spare a reader who starts at
   * `afterMs`, counted up to `limit`.
   */
  votesBehindCut(domain: string, afterMs: number, cut: number, limit: number): number {
    return this.#votes.held(domain)?.countBetween(afterMs, cut, limit) ?? 0
  }

  /**
   * Author time of the first entry held of `domain` past `afterMs` that is not refused, or null. The
   * authority's checkpoint is cut before the first entry no checkpoint of its own domain covers.
   */
  firstFactAfter(domain: string, afterMs: number): number | null {
    const decided = this.#decisions.get(domain)?.decisions
    let first: number | null = null
    for (const [id, entry] of this.#entries.known.get(domain) ?? []) {
      const t = entry.head.at!
      if (t > afterMs && (first === null || t < first) && decided?.get(id) !== 'refused') first = t
    }
    return first
  }

  /**
   * Export the final fold and referenced content at the domain's final cut (the authority's at
   * `throughMs`, when that is earlier). Null for a domain while the authority's history it is judged
   * by is not held (`DomainFinality.lacking`).
   */
  exportCheckpoint(name: string, { throughMs, firstQueries }: { readonly throughMs?: number; readonly firstQueries?: readonly PictureQuestion[] } = {}): Promise<LogCheckpointBundle | null> {
    const domain = this.domainOf(name)
    return this.#whileOpen(async () => (await checkpoints()).exportCheckpoint(this.#checkpointsAccess, domain, throughMs, firstQueries))
  }

  /**
   * What another log, a page or Postgres is shown of this one (docs/SHOWN.md): `rows` under the root of `checkpoint`, which enough of this log's signers signed.
   * `hints`: what came beside it (`decodeCheckpointBundle`), or the base this device made it of. It goes into another log's write as `LogSubmission.shown`.
   */
  showRows(checkpoint: Pick<BootCheckpoint, 'domain' | 'votes'>, hints: SignedState, rows: readonly ShowRow[], options?: ShowRowsOptions): Promise<ShownWithKeys> {
    return this.#whileOpen(async () => (await import('./show-rows.js')).showRows(this.#showAccess, checkpoint, hints, rows, options))
  }

  get #showAccess(): ShowRowsAccess {
    return {
      logId: this.logId, keyOf: this.keyOf, states: this.#states, genesis: this.#genesis,
      registers: () => this.#authorityView?.latest().registers ?? AuthorityRegisters.initial(authorityGenesisOf(this.#genesis)),
      authorityEntries: ids => this.#entries.opened(AUTHORITY_DOMAIN, ids),
      treeOf: registers => this.#authorityRoots.treeOf(registers),
      outcomes: async domain => (await this.#past()).outcomes(domain),
    }
  }

  /** The newest state of the authority that enough of the log's signers signed, where this device can make it too. */
  async #signedAuthority(): Promise<SignedAuthority | null> {
    const view = this.#authorityView, { signers: { step }, lists } = this.#signers(), list = lists.get(rootsList(lists, AUTHORITY_DOMAIN))
    if (view === null || list === undefined) return null
    const signers = new Map(Object.entries(list.signers).filter(([, { since }]) => since <= step.number).map(([by, { weight, until }]) => [by, { weight, untilMs: until * 60_000 }]))
    const last = this.#votes.held(AUTHORITY_DOMAIN)?.latestRoot({ under: step, signers, enough: list.need }) ?? null
    // What this device started from has its votes in the answer that brought it
    const offered = this.#at.lastBoot?.bestCheckpoints[AUTHORITY_DOMAIN] ?? null, first = offered === null ? null : rootNamed(offered.votes)
    const from = first !== null && sameStep(first.under, step) && first.cut.throughMs > (last?.through ?? Number.NEGATIVE_INFINITY) ? { throughMs: first.cut.throughMs, root: first.stateRoot } : null
    const at = from ?? (last === null ? null : { throughMs: last.through, root: last.root })
    if (at === null || at.throughMs < view.startsAtMs || at.throughMs > (this.#decide(AUTHORITY_DOMAIN)?.finalThroughMs ?? Number.NEGATIVE_INFINITY)) return null
    const { registers } = view.atTime(at.throughMs)
    if (this.#authorityRoots.rootOf(registers) !== at.root) return null
    const votes = offered !== null && from !== null ? offered.votes : (await this.#entries.opened(votesDomain(AUTHORITY_DOMAIN), new Set(last!.votes))).map(showRoot)
    return { throughMs: at.throughMs, votes, registers }
  }

  /** What the early words of this log need of the session (`early-word.ts`). */
  get #earlyAccess(): EarlyAccess {
    return {
      logId: this.logId, identity: this.identity, view: this.#authorityView, roots: this.#authorityRoots, entries: this.#entries, book: this.#votes.held(AUTHORITY_DOMAIN), served: this.host !== null, now: () => this.#now(),
      signedMs: async () => (await this.#signedAuthority())?.throughMs ?? 0,
      vote: async root => await this.#votes.vote(AUTHORITY_DOMAIN, () => ({ root })) !== null,
      passKey: key => { this.keys.pass(key) },
      refresh: async () => (await this.submitAuthority([{ relation: 'refresh', people: [] }])).ok,
      sendVotes: () => this.#sendVotes().catch(() => undefined),
    }
  }

  /**
   * Say at once what the authority is now, where other logs go by it and this device took somebody's right away: until enough signers
   * sign that, they put out whom this word may put out (docs/SHOWN.md §1). `proof`: one of the owner's proofs says it instead, and puts out `gone`,
   * also a device that signs. Whether it is said.
   */
  async signEarly(proof?: LogPrincipalIdentity, gone: readonly PrincipalId[] = []): Promise<boolean> {
    const registers = this.#authorityView?.latest().registers
    if (registers === undefined || registers.askedMs === 0 || !this.#votesRead) return false
    // Everybody says it of what they took themselves. Mostly there is nothing, and this comes with every sync
    const lost = new Set([...registers.audiences.values()].map(a => a.lost)), took = this.#entries.of(AUTHORITY_DOMAIN).filter(({ head }) => head.at !== null && lost.has(head.at) && bytesToHex(head.by) === this.identity.id)
    if (proof === undefined && took.length === 0) return false
    return (await import('./early-word.js')).signEarly(() => this.#earlyAccess, Math.max(0, ...took.map(({ head }) => head.at!)), proof && { key: proof, gone })
  }

  /**
   * The same by a passkey in the approval window, and with it what it says of who signs (`says`): one yes is for both. `gone`: whom it puts out, `by`: the passkey, among
   * those of the owner. What comes back writes each, once.
   */
  async askForRemoval(approver: Approver, gone: readonly PrincipalId[], says: readonly AuthorityAssertion[], by: PrincipalId | null): Promise<{ readonly vote: () => Promise<void>; readonly fact: () => Promise<AuthorityFactResult | null> }> {
    this.#assertOpen()
    const { askForRemoval } = await import('./early-word.js'), { creator } = this.#genesis
    return askForRemoval(() => this.#earlyAccess, { approver, creator, votes: this.#votesRead, change: async made => this.#change(await made(this.#authorNow(AUTHORITY_DOMAIN))) }, gone, says, by)
  }

  /** How far the removal of these devices goes: whether the logs that go by this one hear of it (`RemovalStands`). */
  removalStands(gone: readonly PrincipalId[]): Promise<RemovalStands> {
    return this.#whileOpen(async () => {
      const signed = await this.#signedAuthority()
      return (await import('./early-word.js')).removalStands(this.#earlyAccess, this.#showAccess, signed, gone)
    })
  }

  /** Changes whenever `#signedAuthority` may. */
  get rightsMark(): string { return `${this.finality(AUTHORITY_DOMAIN).finalThroughMs}/${this.#votes.held(AUTHORITY_DOMAIN)?.version ?? 0}` }

  /** Since when this device knows of a change of rights that isn't signed. */
  readonly #rightsSince: { ms: number | null } = { ms: null }
  /**
   * Where other logs go by this one (`AuthorityRegisters.askedMs`): sign the state of the authority as it is final now, if somebody's rights have changed
   * since enough of the log's signers signed one, or a day has passed (docs/SHOWN.md §1). Changes in short order get one vote. Of several who would
   * do, the others wait `waitMs` longer for the first. Returns for how long it still waits, or null.
   */
  async signRights(waitMs = 0): Promise<number | null> {
    const view = this.#authorityView, final = view === null ? null : this.#decide(AUTHORITY_DOMAIN)?.finalThroughMs ?? null, { lists } = this.#signers()
    if (view === null || final === null || !(this.identity.id in (lists.get(rootsList(lists, AUTHORITY_DOMAIN))?.signers ?? {}))) return null
    if (view.latest().registers.askedMs === 0) return null
    return (await import('./early-word.js')).signRights(this.#earlyAccess, { final, waitMs, lists, since: this.#rightsSince, signed: () => this.#signedAuthority(), sign: root => this.voteRoot(AUTHORITY_DOMAIN, root) })
  }

  /**
   * Show the seat of this device's person to a log that goes by this one under the name `source`: that they are in one of these audiences, by
   * the newest state signed. `whole`: from this log's first step on, for a reader that hasn't seen the last one. Where one of the owner's proofs put out a device that signs and this
   * one is in the same seat, it shows itself for that one's place by that word. Null: nothing signed says so yet.
   */
  seatFor(source: string, audiences: readonly string[], whole = false): Promise<SaidWithRows | null> {
    return this.#whileOpen(async () => {
      // First, or the other log would never hear that this seat lost its right
      await this.tellFollowed()
      const signed = await this.#signedAuthority()
      return (await import('./seats-between-logs.js')).seatFor(this.#earlyAccess, this.#showAccess, this.#signers(), signed, source, audiences, whole)
    })
  }

  /** Whether this device's person is in by a seat in another log, and their time by it is over. */
  get owesSeat(): boolean {
    const regs = this.#authorityView?.latest().registers
    return regs !== undefined && seatOver(regs, this.identity.id, this.#now())
  }

  /** Say in this log that others go by it, unless it says so already. */
  async tellFollowed(): Promise<void> {
    const regs = this.#authorityView?.latest().registers
    if (regs?.askedMs === 0 && regs.devices.has(this.identity.id)) await this.submitAuthority([{ relation: 'refresh', people: [] }])
  }

  /** What a log with these registers hasn't heard of this one yet (`newsBetween`). */
  newsFor(here: AuthorityRegisters, device?: PrincipalId): Promise<readonly SaidWithRows[]> {
    return this.#whileOpen(async () => {
      const signed = await this.#signedAuthority()
      return (await import('./seats-between-logs.js')).newsFor(here, this.#earlyAccess, this.#showAccess, signed, device)
    })
  }

  /** Tell this log what `there`, which it goes by, says now: who lost a right they have here by it, and that this device's person has one. Returns how many entries that took. */
  async hearFrom(there: Pick<LogSession, 'newsFor' | 'tellFollowed' | 'logId'>): Promise<number> {
    const here = this.#authorityView?.latest().registers
    if (here === undefined || ![...here.sources.values()].some(({ record }) => logOf(record).startsWith(`${there.logId}/`))) return 0
    await there.tellFollowed()
    const news = await there.newsFor(here, this.identity.id)
    for (const { says, shown } of news) {
      const res = await this.submitAuthority(says, { shown })
      if (!res.ok) throw Object.assign(new Error(`${res.code}: ${'reason' in res ? String(res.reason) : ''}`), { code: res.code })
    }
    return news.length
  }

  /** The root that enough of the log's signers signed for `checkpoint`, by the votes and the log's `steps` that came with it. Throws where they aren't enough. */
  signedRoot(checkpoint: BootCheckpoint, steps?: readonly ShownStep[]): Promise<RootAnswer> {
    return this.#whileOpen(async () => (await checkpoints()).signedRoot(this.#checkpointsAccess, checkpoint, steps))
  }

  /** Start domains from published checkpoints: from the roots that enough of the log's signers signed, checked before anything else happens. Refused domains replay instead. */
  installCheckpoints(
    candidates: readonly { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }[],
    options?: {
      /**
       * Domains to start again from the checkpoint though they hold history: ones the service's kept history moved past
       * (`prunedBehind`), whose history here goes, and ones that lack much under it (`signedAhead`), whose history stays in the store.
       */
      readonly rebase?: ReadonlySet<string>
      /** The answer that offered them: what came after them is shown together with them. */
      readonly response?: BootResponse
    },
  ): Promise<{ readonly installed: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
    for (const c of candidates) this.#costs.add('checkpointBytes', c.bundle.byteLength)
    return this.#whileOpen(async () => {
      const { rebase, response } = options ?? {}, bring = response === undefined ? undefined : (domain: string) => this.#takeBootDelta(domain, response, response.bestCheckpoints[domain] ?? null)
      const result = await (await checkpoints()).installCheckpoints(this.#checkpointsAccess, candidates, { ...(rebase === undefined ? {} : { rebase }), ...(bring === undefined ? {} : { bring }) })
      // What this device starts from, it offers its peers (they check it as it did)
      for (const domain of result.installed) {
        const installed = candidates.find(c => c.checkpoint.domain === domain)
        if (installed !== undefined) this.notePeerCheckpoint(installed.checkpoint)
      }
      return result
    })
  }

  /**
   * Keep published checkpoints (each checked as `installCheckpoints` checks
   * them) as starting points for reads of the past, whatever history their domains hold: a read at
   * or after one starts from it rather than from the genesis, and a read at its exact cut (`atMs`)
   * is served even before this device's own checkpoint base. A domain keeps the newest
   * `PAST_CHECKPOINTS`, across reopen.
   */
  addPastCheckpoints(candidates: readonly { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }[]): Promise<{ readonly kept: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
    return checkpoints().then(m => m.addPastCheckpoints(this.#checkpointsAccess, candidates))
  }

  /** The published checkpoints kept as starting points for reads of the past, by cut. */
  pastCheckpointsOf(domain: string): readonly LogCheckpointBase[] {
    return this.#pastCheckpoints.get(domain) ?? []
  }

  #keepPastCheckpoint(base: LogCheckpointBase): void {
    const list = (this.#pastCheckpoints.get(base.domain) ?? []).filter(c => c.throughMs !== base.throughMs)
    list.push(base)
    list.sort((a, b) => a.throughMs - b.throughMs)
    for (const dropped of list.splice(0, Math.max(0, list.length - PAST_CHECKPOINTS))) this.#store?.dropPastCheckpoint(dropped.domain, dropped.throughMs)
    this.#pastCheckpoints.set(base.domain, list)
    if (!list.includes(base)) return
    this.#store?.putPastCheckpoint(base.domain, base.throughMs, checkpointBaseRecord(base))
  }

  /** Canonical SHA-256 state commitment across all domains, authority cut, bindings, and local Prolly views. */
  computeStateRoot(): string {
    this.#assertOpen()
    return this.#computeCommitmentParts().stateRoot
  }

  /**
   * Capture an immutable point-in-time snapshot of all active domains, dynamic + genesis topics,
   * topic bindings, authority grants, and registered local Prolly view roots.
   */
  captureSnapshot(): LogSessionSnapshot {
    this.#assertOpen()
    const domains = new Map<string, LogSessionSnapshot['domains'] extends ReadonlyMap<string, infer D> ? D : never>()
    for (const [domain, live] of [...this.#engines.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      const engine = live.whole, modules = this.#modulePrograms
      // What this state folded: references to records never changed in place
      const folded: FoldedCut = { ...(this.#shownFolds.get(domain) ?? NOTHING_FOLDED), engine }
      domains.set(domain, { ...domainCut(this.#states, engine, hash => modules?.get(hash, domain)), folded, evidence: this.readEvidence(domain) })
    }
    const parts = this.#computeCommitmentParts()
    return {
      stateRoot: parts.stateRoot,
      authorityRoot: parts.authorityRoot,
      bindingsRoot: parts.bindingsRoot,
      domains,
      whoMay: this.#authorityView?.whoMay(Number.MAX_SAFE_INTEGER),
    }
  }

  /** Execute a topic's `query(state, input, ctx)` strictly against a captured snapshot. */
  async queryAtSnapshot(snapshot: StateSnapshot, topic: string, input: unknown): Promise<unknown> {
    this.#assertOpen()
    const domain = domainWith(topic, d => snapshot.domains.get(d)?.states.has(topic) === true) ?? this.domainOf(topic), captured = snapshot.domains.get(domain)
    if (!captured) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    const program = captured.programOf(topic)
    if (isBatch(program)) return (await this.#batchCalls()).ask(program, input as BatchQuery, captured.states, topic, this.#now())
    if (program === undefined) throw topicNotQueryable(topic)
    const read = new Set([topic])
    // Retry a cold read against the pinned cut. Even read-ahead must use
    // this cut's roots and label, never the current domain's replacements.
    const source = { label: captured.label, topicStates: () => captured.states }
    const domains = this.#queryDomains(captured.label, snapshot.domains)
    return this.#requested(() => this.#faultingIn(source, () => program.query(captured.states.get(topic), input, {
      topic,
      topics: queryTopics(captured.states, name => read.add(name)),
      // Those of the capture, so nested reads run the programs bound then
      topicPrograms: captured.topicPrograms,
      label: captured.label,
      whoMay: snapshot.whoMay,
      foldHeads: captured.foldHeads,
      results: captured.results(topic),
      ...(domains === undefined ? {} : { domains }),
    }), read))
  }

  /** The word that `command` of `topic` needs besides `write`, as the program says that runs it now. Null: none, and always so for a batch program, whose entries no right of the log decides. */
  async needOf(topic: string, command: string): Promise<string | null> {
    this.#assertOpen()
    const domain = this.readDomainOf(topic) ?? this.domainOf(topic)
    if (this.#arriving.has(domain)) await this.arrived([domain])
    if (this.#deferredFoldDomains.has(domain)) await this.flushDeferredFolds(domain)
    const engine = this.#engines.get(domain)?.ahead
    if (engine === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    const hash = engine.programAt(topic)
    return this.#needIn(hash === undefined ? undefined : this.#modulePrograms?.get(hash, domain), topic, command, { label: engine.label, topicStates: () => engine.topicStates() })
  }

  /** `needOf`, of the program that runs `topic` in a captured snapshot. */
  async needAtSnapshot(snapshot: StateSnapshot, topic: string, command: string): Promise<string | null> {
    this.#assertOpen()
    const domain = domainWith(topic, d => snapshot.domains.get(d)?.states.has(topic) === true) ?? this.domainOf(topic), captured = snapshot.domains.get(domain)
    if (captured === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    return this.#needIn(captured.programOf(topic), topic, command, { label: captured.label, topicStates: () => captured.states })
  }

  async #needIn(program: LogProgram | undefined, topic: string, command: string, source: ReadSource): Promise<string | null> {
    // The fold does these itself: no program of the topic runs
    if (command === SET_REDUCER || command === ACK_OUTBOX) return null
    if (program === undefined) throw topicNotQueryable(topic)
    if (isBatch(program)) return null
    return this.#requested(() => this.#faultingIn(source, async () => (await program.needsOf?.(command, null, source.label) ?? [])[0] ?? null, new Set([topic])))
  }

  /**
   * What `payload`, a command of the batch program that runs `topic`, may do under the binding in force: the most fuel it can count, and the topics it uses, none
   * for bytes that the program doesn't know. A write names one of them as its topic. Null: the program comes to no end with these bytes, or could need too much
   * memory, so they would be refused with `program:work_limit`.
   */
  async boundOf(topic: string, payload: Uint8Array): Promise<BatchPayloadBound | null> {
    this.#assertOpen()
    return (await this.#batchCalls()).boundOf(this.domainOf(topic), topic, payload)
  }

  /**
   * What the program `ask.module` says of `ask.input` if it stands below the batch program that runs `topic`: the `fuel`, `uses` and `signers` for the ask that an entry makes of it
   * (docs/BATCH_PROGRAMS.md, "Programs below a program"). Null as with `boundOf`.
   */
  async boundBelow(topic: string, ask: { readonly module: string; readonly config: Uint8Array; readonly input: Uint8Array }): Promise<BatchBoundBelow | null> {
    this.#assertOpen()
    return (await this.#batchCalls()).boundBelow(this.domainOf(topic), topic, ask)
  }

  /** The topics of a batch program that fit `template` and have anything in them, or anything that waits, in order. */
  async batchTopics(template: string, at: 'live' | 'final' = 'live'): Promise<readonly string[]> {
    this.#assertOpen()
    return (await this.#batchCalls()).batchTopics(this.domainOf(template), template, at)
  }

  /**
   * What differs between two states in the topics of the batch program that runs `topic`, in the words of its interface `name`. `take` gets it topic by topic, each
   * in parts to be applied in this order; `from` null is the state with nothing in it. A state is a snapshot, or one that `finalState` gave and that may have
   * been written down: then the parts of it have to be there still, or this throws. Where it throws, what `take` was given so far is to be dropped.
   * It throws `BATCH_CHANGES_OTHER_PROGRAM` when another module wrote `from`: whoever keeps a copy begins again from nothing.
   * Topics that have a program of their own below it are left out, unless `below` says otherwise: then each of those tells its own, and `take` hears of which program it is.
   * One that doesn't know the interface has a part with nothing in it. If `topic` has a program of its own below another, it is about that one.
   */
  async changes(topic: string, name: string, from: LogSessionSnapshot | StateRef | null, to: LogSessionSnapshot | StateRef, take: TakeChanges, { below = false }: { readonly below?: boolean } = {}): Promise<void> {
    this.#assertOpen()
    return (await this.#batchCalls()).changes(this.domainOf(topic), topic, name, from, to, take, below, this.#now())
  }

  /**
   * The domain's final state, for a batch program: where it lies (`changes`, `prove`), the root over all topics of batch programs, which `prove` leads to, the
   * cut, and the binding in force. It throws `SESSION_NOT_FINAL` with the reason while `queryFinal` would be `pending`.
   */
  async finalState(name = ROOT_TOPIC): Promise<BatchFinalState> {
    const domain = this.domainOf(name)
    this.#assertOpen()
    return (await this.#batchCalls()).finalState(domain)
  }

  /**
   * A witness for what a final state has at `path`, or that it has nothing there: first the topic, then the way in the program's own tree. It leads to `root`,
   * the root over all topics of batch programs, and `check` of `@chronolog/state-tree` reads it. `at` is the final state now, or one that `finalState` gave:
   * it throws when the parts of that one are gone. `neighbours`: in a private domain, a witness that nothing is there shows the places of others.
   */
  async prove(name: string, path: Path, at: 'final' | StateRef, options?: { readonly neighbours?: boolean }): Promise<{ readonly root: Uint8Array; readonly cut?: FinalCut; readonly witness: Uint8Array; readonly path?: Path }> {
    const domain = this.domainOf(name)
    this.#assertOpen()
    return (await this.#batchCalls()).prove(domain, path, at, options)
  }

  /** Branch hash and Merkle proof for `prefix` and everything below it. */
  async proveBranch(prefix: string, path: Path | null, at: 'final' | StateRef, options?: { readonly neighbours?: boolean }): Promise<{ readonly domainRoot: Uint8Array; readonly branchRoot: Uint8Array | null; readonly cut?: FinalCut; readonly path: Path; readonly witness: Uint8Array }> {
    const domain = this.domainOf(prefix || ROOT_TOPIC)
    this.#assertOpen()
    return (await this.#batchCalls()).proveBranch(domain, prefix, path, at, options)
  }

  /** What program, config and notice hold at `topic` below a batch program at `atMs`, walking ancestors. */
  async held(topic: string, atMs = this.#now(), at: 'live' | 'final' = 'live'): Promise<BatchHeld | null> {
    this.#assertOpen()
    return (await this.#batchCalls()).held(this.domainOf(topic), topic, atMs, at)
  }

  /** Who checks the laws that are asked at `at`, and how many of them may lie (`law_policy`): what is said there or at the nearest place above. Null: nobody. */
  lawPolicy(at: Place = '/'): LawPolicy | null {
    this.#assertOpen()
    const registers = this.#authorityView?.latest().registers
    return registers === undefined ? null : lawPolicyAt(registers, at)
  }

  /** The `ShownRecord` for `(program, law)`, or null if never shown. */
  shownLaw(program: string, law: string): ShownRecord | null {
    this.#assertOpen()
    return this.#authorityView?.latest().registers.shown.get(shownId(program, law)) ?? null
  }

  /** Whether `program` is currently shown to keep `law`, accounting for convictions and transitive lemmas. */
  isLawShown(program: string, law: string): boolean {
    this.#assertOpen()
    const shown = this.#authorityView?.latest().registers.shown
    return shown !== undefined && lawShownIn(shown, program, law)
  }

  /** Enumerate authority `shown` law rows, optionally filtered by `program`, `law`, and/or `standingOnly`. */
  shownLaws(filter: { readonly program?: string; readonly law?: string; readonly standingOnly?: boolean } = {}): readonly ShownRecord[] {
    this.#assertOpen()
    const shown = this.#authorityView?.latest().registers.shown
    if (shown === undefined) return []
    const out: ShownRecord[] = []
    for (const record of shown.values()) {
      if (filter.program !== undefined && record.program !== filter.program) continue
      if (filter.law !== undefined && record.law !== filter.law) continue
      if (filter.standingOnly === true && !lawShownIn(shown, record.program, record.law)) continue
      out.push(record)
    }
    return out
  }

  /** Enumerate phase-1 anti-copying commitments (`law_commit`), optionally filtered by `(program, law)`. */
  lawCommits(filter: { readonly program?: string; readonly law?: string } = {}): readonly { readonly shownKey: string; readonly checker: string; readonly commit: string }[] {
    this.#assertOpen()
    const commits = this.#authorityView?.latest().registers.lawCommits
    if (commits === undefined) return []
    const wantKey = filter.program !== undefined && filter.law !== undefined ? shownId(filter.program, filter.law) : undefined
    const out: { readonly shownKey: string; readonly checker: string; readonly commit: string }[] = []
    for (const [key, commit] of commits.entries()) {
      const sep = key.indexOf(':')
      if (sep < 0) continue
      const shownKey = key.slice(0, sep), checker = key.slice(sep + 1)
      if (wantKey !== undefined && shownKey !== wantKey) continue
      out.push({ shownKey, checker, commit })
    }
    return out
  }

  /** Say who checks the laws that are asked at `at` and below, and how many of them may lie (`law_policy`); null: whoever stands above does. */
  async setLawPolicy(policy: LawPolicy | null, { at = '/', ...options }: SubmitAuthorityOptions & { readonly at?: Place } = {}): Promise<AuthorityFactResult | BatchBindRefused> {
    return this.submitAuthority([{ relation: 'law_policy', at, policy }], options)
  }

  /** Phase-1 anti-copying commitment by an enrolled checker for `(program, law)` (`law_commit`). */
  async commitLawCheck(
    params: { readonly program: string; readonly law: string; readonly proof: string; readonly marks: string },
    options?: SubmitAuthorityOptions,
  ): Promise<AuthorityFactResult | BatchBindRefused> {
    const commitment = lawCommit(params.law, params.program, params.proof, this.identity.id, params.marks)
    return this.submitAuthority([{ relation: 'law_commit', program: params.program, law: params.law, commitment }], options)
  }

  /**
   * Unified letting-in call for apps, contracts, and lemmas (`law_show`, Spec 28 §4.2 part 1).
   * - `by: 'proof'`: deterministically loads `LawChecker` from `lawSpec.checker` in CAS and executes
   *   every law-pinned WASI step against `(program, law, from)` on this device first (and on every
   *   syncing device during authority fold); checker arguments come strictly from the law, never
   *   from the submitter.
   * - `by: 'claims'`: submits `L + 1` enrolled checkers' committed + ML-DSA-65 signed reveals.
   * - `by: 'lemma'`: derives `(program, law)` from shown `(program, from)` and shown lemma `(from -> law)`.
   */
  async showLaw(
    params:
      | {
          readonly program: string
          readonly law: string
          readonly lawSpec: Law
          readonly by: 'proof'
          readonly from: string
          /** Where `program` is what a topic is bound to: what that is the hash of (`programToBind`). */
          readonly bound?: Uint8Array
          readonly partition?: 'public' | 'private'
        }
      | {
          readonly program: string
          readonly law: string
          readonly by: 'claims'
          readonly from: string
          readonly marks: string
          readonly output?: string
          readonly claims: readonly LawClaim[]
        }
      | {
          readonly program: string
          readonly law: string
          readonly by: 'lemma'
          readonly from: string
        },
    options?: SubmitAuthorityOptions,
  ): Promise<ShownRecord> {
    this.#assertOpen()
    let output = params.by === 'claims' ? params.output : undefined, bound: string | undefined
    if (params.by === 'proof') {
      const cas = this.#modulePrograms?.options.cas
      if (cas === undefined) throw Object.assign(new Error('AUTHORITY_LAW_PROOF_INVALID: CAS not available on session'), { code: 'AUTHORITY_LAW_PROOF_INVALID' })
      if (params.from === undefined || params.lawSpec === undefined) {
        throw Object.assign(new Error('AUTHORITY_MALFORMED: by: "proof" requires from and lawSpec'), { code: 'AUTHORITY_MALFORMED' })
      }
      const { runLawProofCheck } = await import('./law-proof-runner.js')
      bound = params.bound === undefined ? undefined : (await putBlobDag(cas, params.bound, params.partition ?? 'public')).hash
      const verdict = await runLawProofCheck(
        {
          program: params.program,
          law: params.law,
          lawSpec: params.lawSpec,
          proof: params.from,
          ...(bound === undefined ? {} : { bound }),
        },
        {
          cas,
          ...(params.partition === undefined ? {} : { partition: params.partition }),
          fetchMissing: (hashes, isPublic) => this.fetchContent(hashes, undefined, { isPublic }).then(() => undefined),
        },
      )
      if (verdict === 'pending' || verdict === 'sealed') throw Object.assign(new Error('AUTHORITY_LAW_PROOF_MISSING: this device lacks part of what the check takes'), { code: 'AUTHORITY_LAW_PROOF_MISSING' })
      if (!verdict.ok) {
        throw Object.assign(new Error(`AUTHORITY_LAW_PROOF_INVALID: ${verdict.reason}`), { code: 'AUTHORITY_LAW_PROOF_INVALID', detail: verdict.reason })
      }
      if (verdict.output !== null) output = verdict.output
      this.#lawProofCache.set(lawProofKey({ program: params.program, law: params.law, proof: params.from, ...(bound === undefined ? {} : { bound }) }), verdict)
      await this.#ensureLawProofCheck()
      if (params.partition !== 'private' && this.host !== null) {
        const toPublish = [params.from, params.lawSpec.checker, ...(bound === undefined ? [] : [bound])]
        await this.publishContent(toPublish).catch(() => undefined)
      }
    }
    const assertion: AuthorityAssertion = params.by === 'claims'
      ? {
          relation: 'law_show',
          program: params.program,
          law: params.law,
          by: 'claims',
          from: params.from,
          marks: params.marks,
          claims: [...params.claims].sort((a, b) => (a.checker < b.checker ? -1 : a.checker > b.checker ? 1 : 0)),
          ...(output === undefined ? {} : { output }),
        }
      : params.by === 'lemma'
        ? { relation: 'law_show', program: params.program, law: params.law, by: 'lemma', from: params.from }
        : {
            relation: 'law_show',
            program: params.program,
            law: params.law,
            by: 'proof',
            from: params.from,
            lawSpec: params.lawSpec,
            ...(bound === undefined ? {} : { bound }),
            ...(output === undefined ? {} : { output }),
          }
    const res = await this.submitAuthority([assertion], options)
    if (!res.ok) throw Object.assign(new Error(`${res.code}: ${'reason' in res ? res.reason : ''}`), { code: res.code })
    return this.shownLaw(params.program, params.law)!
  }

  /** Permanently convict a false `shown` record by `L + 1` enrolled checkers (`law_convict`). */
  async convictLaw(
    params: {
      readonly program: string
      readonly law: string
      readonly proof: string
      readonly reason: string
      readonly refuters: readonly PrincipalId[]
      readonly signatures: readonly string[]
    },
    options?: SubmitAuthorityOptions,
  ): Promise<ShownRecord> {
    this.#assertOpen()
    const res = await this.submitAuthority([{ relation: 'law_convict', ...params }], options)
    if (!res.ok) throw Object.assign(new Error(`${res.code}: ${'reason' in res ? res.reason : ''}`), { code: res.code })
    return this.shownLaw(params.program, params.law)!
  }

  /** What answers these calls, loaded with the first one. */
  #batchCalls(): Promise<BatchCalls> {
    this.#batchCallsLoaded ??= import('./batch-calls.js').then(({ BatchCalls }) => new BatchCalls({
      states: this.#states,
      programs: this.#modulePrograms!,
      has: domain => this.#domainSpecs.has(domain),
      live: domain => this.#engines.get(domain)?.ahead,
      settled: domain => this.#settledEngines.get(domain)?.engine,
      flushed: async domain => { if (this.#deferredFoldDomains.has(domain)) await this.flushDeferredFolds(domain) },
      atFinal: (domain, read) => this.#atFinal(domain, read),
      logRows: (domain, count) => this.#logRows(domain, count),
      bindings: () => [...this.#authorityView?.bindings(Number.MAX_SAFE_INTEGER).values() ?? []],
      interpreterRef: (name, topic) => this.#registryOf(this.domainOf(topic))(name, Number.MAX_SAFE_INTEGER)?.ref ?? '',
      programFor: binding => this.#programFor(binding),
    }))
    this.#batchCallsLoaded.catch(() => { this.#batchCallsLoaded = null })
    return this.#batchCallsLoaded
  }
  #batchCallsLoaded: Promise<BatchCalls> | null = null

  /** Content that somebody names in a private domain, loaded with the first such name. */
  #ownContent(): Promise<OwnContent> {
    this.#ownContentLoaded ??= import('./own-content.js').then(({ OwnContent }) => new OwnContent({
      states: this.#states,
      cas: () => this.#modulePrograms!.options.cas,
      fetchContent: hashes => this.fetchContent(hashes),
      fetchOpen: (...asked) => this.#fetchOpen(...asked),
      refusePrivate: async hashes => (await authoring()).refusePrivate(this.#claimed, hashes),
      declaredAfter: (domain, atMs) => [...this.#entries.known.get(domain)?.values() ?? []].flatMap(entry => entry.head.at! > atMs ? entry.content : []).slice(0, 256),
    }))
    this.#ownContentLoaded.catch(() => { this.#ownContentLoaded = null })
    return this.#ownContentLoaded
  }
  #ownContentLoaded: Promise<OwnContent> | null = null

  /** What bindings of private domains run, by domain and program, as far as they were opened here. */
  readonly #opened = new Map<string, Pick<BindRegister, 'module' | 'imports' | 'config'>>()
  #runOf(b: BindRegister): BindRegister | undefined {
    const own = this.#opened.get(`${b.domain} ${b.programHash}`)
    return own !== undefined ? { ...b, ...own } : (domainLabel(this.#domainSpecs.get(b.domain)) ?? 'public') === 'public' ? b : undefined
  }
  /** What such a binding runs, and names by a sealed copy only. */
  readonly #behindCopies = new Set<string>()
  async #opens(b: BindRegister): Promise<BindRegister> {
    if (this.#runOf(b) === undefined) {
      const own = await (await this.#ownContent()).runs(b), names = (of: Pick<BindRegister, 'module' | 'imports' | 'config'>) => contentResourceHashes([of.module, of.imports, of.config ?? null]), said = new Set(names(b))
      for (const hash of names(own)) if (!said.has(hash)) this.#behindCopies.add(hash)
      this.#opened.set(`${b.domain} ${b.programHash}`, own)
    }
    return this.#runOf(b)!
  }
  /** Fetches what bindings run. What they name themselves anybody may hear, and the rest is asked for by its copy. An interpreter or builtin comes as every program that the registry names. */
  async #fetchBound(hashes: readonly string[]): Promise<void> {
    const programs = hashes.filter(hash => this.#registryNames(casRef(hash), 'interpreter') || this.#registryNames(casRef(hash), 'builtin')), rest = hashes.filter(hash => !programs.includes(hash))
    const open = rest.filter(hash => !this.#behindCopies.has(hash)), others = rest.filter(hash => this.#behindCopies.has(hash))
    await Promise.all([...programs.map(hash => this.#interpreterHere(casRef(hash))), open.length > 0 && this.fetchContent(open, undefined, { isPublic: true }), others.length > 0 && this.fetchContent(others)])
  }

  /** `program` as `bindTopic` names it in the log: whoever names it so beforehand names the same program. */
  asBound<T extends Omit<BindTopicParams, 'domain' | 'topic'>>(domain: string, program: T): Promise<T> {
    this.#assertOpen()
    return this.#nameable(domain, program)
  }

  /** `program` as a binding of `domain` may name it to anybody (`OwnContent.bound`). It throws where it names private content that would have to go out openly. */
  async #nameable<T extends Omit<BindTopicParams, 'domain' | 'topic'>>(domain: string, program: T): Promise<T> {
    const sealed = this.#modulePrograms !== null && this.#states.epochs(domain) !== null
    await (await authoring()).refusePrivate(this.#claimed, sealed ? contentResourceHashes([program.initialState ?? null]) : bindContent(program))
    return sealed ? (await this.#ownContent()).bound(domain, program) : program
  }

  /** Read a topic through its program's `query(state, input, ctx)`. A batch program is asked a `BatchQuery`, and `topic` may be a name with a `*` that it is bound to. */
  async query(topic: string, input: unknown): Promise<unknown> {
    this.#assertOpen()
    const domain = this.readDomainOf(topic) ?? this.domainOf(topic)
    if (this.#arriving.has(domain)) await this.arrived([domain])
    if (this.#deferredFoldDomains.has(domain)) await this.flushDeferredFolds(domain)
    const engine = this.#engines.get(domain)?.ahead
    if (!engine) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    return this.#requested(() => this.#queryEngine(engine, topic, input))
  }

  // ── Idle prefetch (docs/LAZY_MEMORY.md#idle-prefetch) ──

  #openIdlePrefetch(options: LogSessionOptions): IdlePrefetcher | null {
    const idle = options.idlePrefetch
    const cas = options.modules?.cas
    if (idle === false || cas === undefined || options.host === undefined) return null
    // Idle time as the platform reports it; a page's worker has no idle callback but stands for
    // its page; a server process has neither and prefetches only when given a `schedule`
    const g = globalThis as { requestIdleCallback?: unknown; WorkerGlobalScope?: unknown }
    const schedule = idle?.schedule ?? (typeof g.requestIdleCallback === 'function' ? undefined
      : typeof g.WorkerGlobalScope === 'function' ? (work: () => void) => { setTimeout(work, 50) } : null)
    if (schedule === null) return null
    const visible = idle?.visible ?? pageVisible
    return new IdlePrefetcher({
      fetch: async (hashes, request) => {
        const host = this.host
        if (host === null || this.#closing !== null) return
        const known = await this.#states.askable(hashes)
        if (known.length > 0) await this.#fetchNodesInto(cas, host, known, null, { ...request, idle: true, idlePriority: request.priority })
      },
      busy: priority => ((priority === 'active' || priority === 'explicit') ? this.#demandReads > 0 : this.foregroundBusy) || !visible(),
      saveData: () => this.#savesData(),
      ...(idle?.budget !== undefined ? { budget: idle.budget } : {}),
      ...(schedule !== undefined ? { schedule } : {}),
      storageFree: () => this.#storageFree(),
      onBytes: bytes => this.#costs.add('idleFetchedBytes', bytes),
      ...(idle?.onError !== undefined ? { onError: idle.onError } : {}),
      onPreempt: () => this.#costs.add('idlePreempted'),
    })
  }

  /**
   * Fetch `target` while the session is idle, at the lowest priority, preempted by any demand read
   * (docs/LAZY_MEMORY.md#idle-prefetch): content references (`cas:sha256-…` or hex), each with all
   * it links, or a topic's likely next reads (the pages its processes and machines resume from
   * next, by their claimers' advice, and the content its latest entries name). Only what the store
   * holds changes. A no-op when idle prefetch is off; held back while the user saves data.
   */
  prefetch(target: readonly string[] | { readonly topic: string }, options: { readonly priority?: 'idle' | 'explicit' | 'active' } = {}): IdleHandle {
    this.#assertOpen()
    if (options.priority !== undefined && options.priority !== 'idle' && options.priority !== 'explicit' && options.priority !== 'active') {
      throw new Error('PREFETCH_PRIORITY_INVALID')
    }
    const idle = this.#idle
    if (idle === null) return { cancel: () => {}, onRelease: listener => listener() }
    let hashes: string[]
    let advice: { readonly hotPages: string; readonly table: DerivationTable } | undefined
    if (Array.isArray(target)) {
      hashes = (target as readonly string[]).map(ref => {
        const h = /^(?:cas:sha256-)?([0-9a-f]{64})$/u.exec(ref)?.[1]
        if (h === undefined) throw new Error('PREFETCH_REF_INVALID')
        return h
      })
    } else {
      const topic = (target as { readonly topic: string }).topic
      if (typeof topic !== 'string') throw new Error('PREFETCH_TARGET_INVALID')
      hashes = [...this.#recentContent.get(topic) ?? []].reverse()
      advice = this.#recentAdvice.get(topic)
    }
    const queuePriority = options.priority === 'idle' ? 'content' : options.priority ?? 'explicit'
    const key = `explicit:${Array.isArray(target) ? hashes.join(',') : `topic:${(target as { topic: string }).topic}`}`
    return idle.enqueue({ key, priority: queuePriority, run: async fetch => {
      if (advice !== undefined) await advice.table.prefetchAdvised(advice.hotPages, h => fetch(h, { links: false }))
      for (const h of hashes) await fetch([h])
    } })
  }

  #idleEnqueue(job: IdleJob): void {
    if (this.#closing === null) this.#idle?.enqueue(job)
  }

  /** A claimed answer of `binding`'s program came with its claimers' working set: the pages its next resume reads may come while idle. */
  #idleAdvice(binding: BindRegister, table: DerivationTable, hotPages: string): void {
    const topic = binding.topics[0]!
    if (this.#idle === null) return
    if (this.#closing !== null) return
    const prior = this.#recentAdvice.get(topic)
    if (prior?.hotPages === hotPages && prior.table === table) return
    this.#recentAdvice.delete(topic)
    this.#recentAdvice.set(topic, { hotPages, table })
    while (this.#recentAdvice.size > IDLE_TOPICS) this.#recentAdvice.delete(this.#recentAdvice.keys().next().value!)
    const active = this.#tableTopics(table, binding.domain).some(t => this.demand.observes(binding.domain, t)) ||
      (this.interests.mode === 'focused' && binding.topics.some(t => this.interests.isInterested(t)))
    const priority = active ? 'active' : 'advice'
    this.#idle.enqueue({ key: `advice:${topic}`, priority, run: fetch => table.prefetchAdvised(hotPages, h => fetch(h, { links: false })) }, { replace: true })
  }

  /**
   * A resident process resumed on this device from `root` without advice: the rest of its image, in
   * closure answers. Its next steps read it, so it is not speculative (it runs with data saver on
   * too), and it stops at the image's size (at most `MAX_IDLE_ALLOWANCE`).
   */
  #idleImage(root: string, memoryBytes: number): void {
    // With its tree's interior nodes: 32 bytes per page and level, under 1/64 of the pages' bytes
    this.#idleEnqueue({
      key: `image:${root}`,
      priority: 'image',
      allowance: memoryBytes + Math.ceil(memoryBytes / 64),
      run: async fetch => {
        const cas = this.#modulePrograms?.options.cas
        if (cas !== undefined && memoryBytes > 0 && memoryBytes <= 128 * 1024 * 1024) {
          if (await (await this.#processPrefetch()).streamMemory(cas, root, memoryBytes)) return
        }
        await fetch([root])
      },
    })
  }

  /** Loaded with the first process. */
  #processPrefetch(): Promise<ProcessPrefetch> {
    const session = this
    this.#processPrefetchLoaded ??= import('./process-prefetch.js').then(({ ProcessPrefetch }) => new ProcessPrefetch({
      get host() { return session.host },
      blob: (...asked) => this.#blobOf(...asked),
      get closed() { return session.#closing !== null },
      get sandbox() { return session.#modulePrograms?.options.sandbox },
      hostHolds: hashes => { for (const h of hashes) this.#at.holds.add(h) },
      imageNamed: hash => this.imageNamed(hash),
    }))
    this.#processPrefetchLoaded.catch(() => { this.#processPrefetchLoaded = null })
    return this.#processPrefetchLoaded
  }
  #processPrefetchLoaded: Promise<ProcessPrefetch> | null = null

  /**
   * Prefetch a WASI derivation's minimal cold-start working set while idle: its descriptor alone,
   * its `program` closure (e.g. `chronolog-shell.wasm`), its `image` node + `/pkg/*` root
   * manifests alone (never unused package bodies), and optionally a mounted VFS drive's Prolly
   * index + direct directory dentries (never file bodies).
   */
  prefetchWasiDescriptor(target: {
    readonly descriptorRef: string
    readonly checkpointRoot?: string | null
    readonly ramRoot?: string | null
    readonly driveRoot?: string | null
    readonly driveDirs?: readonly string[]
    readonly priority?: 'idle' | 'explicit' | 'active'
  }): IdleHandle {
    this.#assertOpen()
    const idle = this.#idle
    const cas = this.#modulePrograms?.options.cas
    const h = CAS_REF_HEX.exec(target.descriptorRef)?.[1]
    if (idle === null || cas === undefined || h === undefined) return { cancel: () => {}, onRelease: listener => listener() }
    const driveHash = typeof target.driveRoot === 'string'
      ? (/^(?:cas:sha256-)?([0-9a-f]{64})$/u.exec(target.driveRoot)?.[1] ?? null)
      : null
    const ckptHash = typeof target.checkpointRoot === 'string'
      ? (/^(?:cas:sha256-)?([0-9a-f]{64})$/u.exec(target.checkpointRoot)?.[1] ?? null)
      : null
    const ramHash = typeof target.ramRoot === 'string'
      ? (/^(?:cas:sha256-)?([0-9a-f]{64})$/u.exec(target.ramRoot)?.[1] ?? null)
      : null
    const driveDirs = driveHash === null ? [] : [...new Set(target.driveDirs ?? ['/'])].sort()
    const priority = target.priority === 'active' ? 'active' : target.priority === 'idle' ? 'programs' : 'explicit'
    return idle.enqueue({
      key: `wasi-desc:${h}:${ckptHash ?? ''}:${ramHash ?? ''}:${driveHash ?? ''}:${JSON.stringify(driveDirs)}`,
      priority,
      run: async fetch => {
        await (await this.#processPrefetch()).process(cas, { descriptor: h, checkpoint: ckptHash, ram: ramHash, drive: driveHash, driveDirs }, fetch)
      },
    })
  }

  /** A process this replica follows: its descriptor, then its program and package roots (never unused image bodies). */
  #idleProgram(binding: BindRegister, descriptorRef: string): void {
    if (this.interests.mode === 'focused' && !binding.topics.some(t => this.interests.isInterested(t))) return
    const cas = this.#modulePrograms?.options.cas
    const h = CAS_REF_HEX.exec(descriptorRef)?.[1]
    if (cas === undefined || h === undefined) return
    this.#idleEnqueue({ key: `program:${h}`, priority: 'programs', run: async fetch => {
      if (await cas.get(h, 'public') === null) await fetch([h], { links: false })
      if (await cas.get(h, 'public') === null) return
      const { readWasiProcV3Descriptor } = await import('@chronolog/materializer/derivation-table')
      const program = CAS_REF_HEX.exec((await readWasiProcV3Descriptor(cas, `cas:sha256-${h}`, 'public')).program)![1]!
      // Also when its root is held: an earlier download may have brought only a part of it
      await fetch([program])
    } })
  }

  /** The bytes of the nodes this device holds under `root`, counted until they reach `most`. */
  async #heldUnder(root: string, most: number, signal: AbortSignal): Promise<number> {
    const cas = this.#modulePrograms?.options.cas
    if (cas === undefined) return 0
    const seen = new Set([root]), want = [root]
    let bytes = 0
    while (want.length > 0 && bytes < most && !signal.aborted) {
      for (const node of await cas.getMany(want.splice(0, 32), 'public', { view: true })) {
        if (node === null) continue
        bytes += node.bytes.byteLength
        for (const link of node.links) if (!seen.has(link)) { seen.add(link); want.push(link) }
      }
    }
    return bytes
  }

  /** The content the latest public entries name, kept per topic (`prefetch({ topic })`) and fetched while idle. */
  #idleRecent(facts: readonly LogEntry[]): void {
    if (this.#idle === null) return
    const focused = this.interests.mode === 'focused'
    for (const entry of facts.slice(-IDLE_RECENT_FACTS)) {
      const declared = entry.content.slice(0, IDLE_REFS_PER_FACT)
      for (const { topic, input } of commandsOf(entry)) {
        const refs = [...new Set([...contentRefsIn(input, IDLE_REFS_PER_FACT), ...declared])].slice(0, IDLE_REFS_PER_FACT)
        if (refs.length === 0) continue
        const kept = (this.#recentContent.get(topic) ?? []).filter(h => !refs.includes(h))
        kept.push(...refs)
        this.#recentContent.delete(topic)
        this.#recentContent.set(topic, kept.slice(-IDLE_REFS_PER_TOPIC))
        while (this.#recentContent.size > IDLE_TOPICS) this.#recentContent.delete(this.#recentContent.keys().next().value!)
        if (focused && !this.interests.isInterested(topic)) continue
        for (const h of refs) this.#idleEnqueue({ key: `content:${h}`, priority: 'content', limit: IDLE_CONTENT_LIMIT, held: signal => this.#heldUnder(h, IDLE_CONTENT_LIMIT, signal), run: fetch => fetch([h]) })
      }
    }
  }

  /**
   * Fetch public content of the log (and everything it links) into the module store. Throws
   * `CONTENT_MISSING` when the host does not hold a node. With explicit limits, validates the
   * entire reachable graph, including cached roots with missing descendants, and checks each
   * fetched batch before storing or following it. Limits do not establish retention ownership.
   */
  async fetchContent(hashes: readonly string[], limits?: ContentFetchLimits, progress?: {
    /** Bytes of the nodes each answer brought (a prefetch's progress). */
    readonly onBytes?: (bytes: number) => void
    /** Stop between local reads and host requests when a prefetch is cancelled. */
    readonly signal?: AbortSignal
    /** `false`: fetch the named nodes alone, not what they link (pages of a working set). */
    readonly links?: false
    /** Control server-side closure expansion (`'adaptive'` probes headers and stops on warm CoW deltas). */
    readonly closure?: false | 'adaptive'
    /** The data bytes of the one root, when its reference declares them (`ContentProgress.total`). */
    readonly total?: number
    /** Somebody says that this content is public. Without that, in a log with private domains, only what the log itself says so of is asked for by name. */
    readonly isPublic?: boolean
    /** Cap a single closure fetch to this many encoded bytes and stop after one round. */
    readonly maxBytes?: number
  }): Promise<number> {
    this.#assertOpen()
    const cas = this.#modulePrograms?.options.cas
    if (limits !== undefined) {
      if (cas === undefined) throw new Error('CONTENT_FETCH_UNAVAILABLE')
      const host = this.host
      // As asked now: what the caller changes while the code loads changes nothing
      const roots: readonly string[] = Array.isArray(hashes) ? (hashes as readonly string[]).slice() : hashes, within = { ...limits }
      return import('./content-fetch.js').then(({ fetchBoundedContent }) => fetchBoundedContent(cas, roots, within, host === null ? undefined : requested => this.#askContentNamed(requested)))
    }
    return cas === undefined ? 0 : this.#fetchContentInto(cas, hashes, progress)
  }

  /** Fetches nodes that are called so in the clear, such as sealed copies. */
  async #fetchOpen(cas: ContentAddressedStore, hashes: readonly string[], links: boolean, maxBytes?: number): Promise<void> {
    if (this.host !== null || this.#hasContentFallback()) {
      await this.#fetchNodesInto(cas, this.host, publicNames(hashes), null, {
        ...(links ? {} : { links: false as const }),
        ...(maxBytes !== undefined ? { maxBytes } : {}),
      })
    }
  }

  async #fetchContentInto(cas: ContentAddressedStore, hashes: readonly string[], progress?: {
    readonly onBytes?: (bytes: number) => void
    readonly signal?: AbortSignal
    readonly links?: false
    readonly closure?: false | 'adaptive'
    readonly total?: number
    readonly isPublic?: boolean
    readonly maxBytes?: number
  }): Promise<number> {
    const alone = progress?.links === false
    // A standard program comes from this build's own code, and links nothing
    hashes = await this.takeStandardPrograms(hashes)
    if (hashes.length === 0) return 0
    let names: readonly PublicName[]
    if (progress?.isPublic === true) names = publicNames(hashes)
    else {
      hashes = await this.#states.openInto(cas, hashes, !alone, progress?.maxBytes)
      if (this.host === null && !this.#hasContentFallback()) return 0
      names = await this.#states.askable(hashes)
      if (names.length < hashes.length) {
        await this.#states.fetchUnknown(cas, hashes, names, !alone, unknown => this.#contentFromPeers(cas, unknown, progress?.signal, true), more => this.#fetchContentInto(cas, more, progress))
        return hashes.length
      }
    }
    if (names.length === 0) return 0
    const host = this.host
    if (host === null && !this.#hasContentFallback()) return 0
    // A whole read (what the roots link too) reports its progress; a node read alone does not
    const shown = progress?.links !== false && this.#contentProgress.active
      ? new ContentReadProgress(this.#contentProgress, [...new Set(hashes)], progress?.total) : null
    let completed = false
    try {
      const fetched = await this.#fetchNodesInto(cas, host, names, shown, progress)
      completed = true
      if (alone && this.privateDomains().length > 0) await this.#states.heard((await cas.getMany(hashes, 'public')).flatMap(node => node?.links ?? []))
      return fetched
    } finally {
      shown?.flush(true, completed)
    }
  }

  /**
   * Stream and verify an entire immutable CAS subgraph rooted at `rootHash` via `GET /getBlob?...&t=pack`,
   * persisting only nodes not already held in `cas`, each as the host has it stored, recording all verified hashes in `AtHost.holds`,
   * and returning `null` cleanly on 404/unsupported/corrupt streams so `#fetchNodesInto` falls back
   * transparently to chunked `getContent` + peers. Whoever asks for the same root meanwhile takes part in the one request.
   */
  async #tryFetchPackInto(cas: ContentAddressedStore, host: LogServiceApi, rootHash: PublicName, shown: ContentReadProgress | null, progress?: NodeFetchOptions): Promise<PackFetched | null> {
    if (host.fetchBlob === undefined) return null
    progress?.signal?.throwIfAborted()
    // What comes into the device's store a branch over it reads too
    const own = this.#modulePrograms?.options.cas, under = this.#packsComing.get(rootHash)
    let coming = under
    if (coming === undefined || coming.host !== host || coming.request.left || (coming.cas !== cas && coming.cas !== own)) {
      const pack: PackComing = { cas, host, request: new SharedRequest((signal, tell) => this.#fetchPack(cas, host, rootHash, signal, tell)
        .finally(() => { if (this.#packsComing.get(rootHash) === pack) this.#packsComing.delete(rootHash) })) }
      coming = pack
      if (under === undefined || under.request.left || cas === own) this.#packsComing.set(rootHash, pack)
    }
    const arrived = coming.request.join(progress?.signal, ({ newBytes, nodes }) => {
      for (const node of nodes) shown?.node(node.hash, node.size, node.links, true)
      if (newBytes > 0) progress?.onBytes?.(newBytes)
      shown?.flush()
    })
    if (progress?.idle === true) return arrived
    // Somebody waits for it: what is only fetched ahead steps aside, unless it is this very pack
    this.#demandReads++
    this.#idle?.preempt()
    try { return await arrived } finally { if (--this.#demandReads === 0) this.#idle?.poke() }
  }

  /** The packs on their way, by root. */
  readonly #packsComing = new Map<string, PackComing>()

  async #fetchPack(cas: ContentAddressedStore, host: LogServiceApi, rootHash: PublicName, signal: AbortSignal, tell: (arrived: PackArrived) => void): Promise<PackFetched | null> {
    try {
      const response = await host.fetchBlob!(this.#unnamed.has(rootHash) && this.#at.givesContent ? null : this.logId, rootHash, { mediaType: 'pack', signal })
      if (response === null) return null
      const bodyStream = response.body ?? new Response(await response.arrayBuffer()).body
      if (bodyStream === null) return null
      let fetchedCount = 0
      const decoded = await streamDecodeCasPack(bodyStream, {
        rootHash,
        maxBytes: 64 * 1024 * 1024,
        maxNodes: 32_768,
        maxNodeBytes: cas.maxChunkBytes + 65_536,
        signal,
        onBatch: async batch => {
          const existing = await cas.getMany(batch.map(n => n.hash), 'public', { view: true })
          const fresh: { hash: string; bytes: Uint8Array; partition: 'public' }[] = []
          const nodes: PackArrived['nodes'][number][] = []
          let newBytes = 0
          for (let i = 0; i < batch.length; i++) {
            const node = batch[i]!
            this.#at.holds.add(node.hash)
            this.#unnamed.learn(node.hash, node.links)
            if (existing[i] !== null) continue
            fresh.push({ hash: node.hash, bytes: node.encoded, partition: 'public' })
            newBytes += node.encoded.byteLength
            nodes.push({ hash: node.hash, size: node.payloadBytes, links: node.links })
          }
          if (fresh.length > 0) {
            await cas.putManyVerified(fresh, { soon: true })
            fetchedCount += fresh.length
          }
          tell({ newBytes, nodes })
        },
      })
      return {
        complete: decoded.complete,
        fetchedCount,
        allHashes: decoded.allHashes,
        frontier: decoded.frontier,
      }
    } catch (err) {
      if (signal.aborted) throw err
      return null
    }
  }

  /** `#tryFetchPackInto` of each root, side by side: each holds one batch of nodes at most. What is only fetched ahead takes one connection. */
  async #fetchPacks(cas: ContentAddressedStore, host: LogServiceApi, roots: readonly string[], shown: ContentReadProgress | null, progress?: NodeFetchOptions): Promise<readonly (PackFetched | null)[]> {
    const packs: (PackFetched | null)[] = roots.map(() => null)
    let next = 0
    await Promise.all(Array.from({ length: Math.min(progress?.idle === true ? 1 : PACKS_AT_ONCE, roots.length) }, async () => {
      while (next < roots.length) {
        progress?.signal?.throwIfAborted()
        progress?.yielded?.throwIfAborted()
        const at = next++
        packs[at] = await this.#tryFetchPackInto(cas, host, roots[at] as PublicName, shown, progress)
      }
    }))
    return packs
  }

  async #fetchNodesInto(cas: ContentAddressedStore, host: LogServiceApi | null, hashes: readonly PublicName[], shown: ContentReadProgress | null, progress?: NodeFetchOptions): Promise<number> {
    // Nodes that came and are not stored yet: whoever asks for one of them meanwhile joins its request (`#getContentOnce`)
    const coming: (() => void)[] = []
    const stored = (): void => { for (const release of coming.splice(0)) release() }
    let over = false
    try {
      return await this.#fetchRounds(cas, host, hashes, shown, progress, release => { if (over) release(); else coming.push(release) }, stored)
    } finally {
      over = true
      stored()
    }
  }

  async #fetchRounds(cas: ContentAddressedStore, host: LogServiceApi | null, hashes: readonly PublicName[], shown: ContentReadProgress | null, progress: NodeFetchOptions | undefined,
    untilStored: (release: () => void) => void, stored: () => void): Promise<number> {
    const goOn = (): void => { progress?.signal?.throwIfAborted(); progress?.yielded?.throwIfAborted() }
    const initialRoots = new Set<string>(hashes)
    // What public content names is public too, so all that is found from here on may be asked for
    const want = [...initialRoots]
    const seen = new Set<string>()
    const trackComplete = progress?.links !== false && progress?.bestEffort !== true && progress?.maxBytes === undefined
    // What is here whole isn't read again, also where an earlier page of this device found it so
    const loading = trackComplete ? cas.loadWhole() : null
    if (loading !== null) await loading.catch(() => {})
    const began = cas.readCacheIdentity, isWhole = (hash: string): boolean => trackComplete && cas.isWhole(hash)
    const packEligible = host !== null && host.fetchBlob !== undefined
      && progress?.links !== false
      && progress?.closure !== false
      && progress?.bestEffort !== true
      && progress?.maxBytes === undefined
      // A pack starts again from its root after a preemption, and does not stop at a limit
      && progress?.idlePriority !== 'content'
      && initialRoots.size > 0
      && initialRoots.size <= 4
    const packAttempted = new Set<string>()
    const rootCandidateLinks = new Map<string, readonly string[]>()
    // A fully warm root produces no progress. Inside a cold root the listener
    // still needs cached leaf sizes to account for a resumed transfer.
    const walkedInterior: string[] = []
    let hadIncomplete = false
    let fetched = 0
    let round = 0
    /** Stores nodes that somebody sent, and goes on to what they link. */
    const keep = async (nodes: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly partition: 'public' }[]): Promise<void> => {
      if (nodes.length === 0) return
      // Whoever waits for it reads it before it is stored; what names it to others waits for the store (`assertStored`)
      await cas.putManyVerified(nodes, { soon: true })
      // Plain bytes, as a builtin's expected size counts them
      progress?.onBytes?.(nodes.reduce((n, node) => n + node.bytes.byteLength, 0))
      fetched += nodes.length
      if (progress?.links !== false && progress?.maxBytes === undefined) for (const n of nodes) {
        const links = trustedCasNodeLinks(n.bytes)
        if (links.length > 0 && walkedInterior.length < 4096) walkedInterior.push(n.hash)
        for (const link of links) if (!seen.has(link)) want.push(link)
      }
    }
    const applyPackedRoots = async (candidates: readonly string[], todo: string[]): Promise<void> => {
      if (host === null) return
      const receivedSet = new Set<string>()
      const roots = candidates.filter(rootHash => !packAttempted.has(rootHash))
      for (const rootHash of roots) packAttempted.add(rootHash)
      const packs = await this.#fetchPacks(cas, host, roots, shown, progress)
      for (const [at, rootHash] of roots.entries()) {
        const packed = packs[at] ?? null
        if (packed === null) continue
        fetched += packed.fetchedCount
        for (const h of packed.allHashes) {
          seen.add(h)
          receivedSet.add(h)
        }
        if (packed.complete) {
          if (trackComplete) cas.noteWhole([rootHash], began)
        } else {
          for (const h of packed.frontier) if (!seen.has(h)) want.push(h)
        }
      }
      if (receivedSet.size > 0) {
        let write = 0
        for (let i = 0; i < todo.length; i++) {
          if (!receivedSet.has(todo[i]!)) todo[write++] = todo[i]!
        }
        todo.length = write
        let wWrite = 0
        for (let i = 0; i < want.length; i++) {
          if (!receivedSet.has(want[i]!)) want[wWrite++] = want[i]!
        }
        want.length = wWrite
      }
    }
    while (want.length > 0) {
      goOn()
      const todo: string[] = []
      let roundHits = 0
      const batch: string[] = []
      for (const h of want.splice(0, 4096)) {
        if (seen.has(h)) continue
        seen.add(h)
        if ((shown === null || initialRoots.has(h)) && isWhole(h)) {
          roundHits++
          continue
        }
        const size = cas.leafSize(h, 'public')
        if (size !== null) {
          roundHits++
          shown?.node(h, size, [], false)
          continue
        }
        batch.push(h)
      }
      for (let at = 0; at < batch.length; at += 128) {
        goOn()
        const chunk = batch.slice(at, at + 128)
        const nodes = await cas.getMany(chunk, 'public', { view: true })
        goOn()
        for (let i = 0; i < chunk.length; i++) {
          const h = chunk[i]!
          const node = nodes[i] ?? null
          if (node === null) todo.push(h)
          else {
            roundHits++
            shown?.node(h, node.bytes.byteLength, node.links, false)
            if (progress?.links !== false) {
              if (packEligible && round === 0 && initialRoots.has(h) && node.links.length >= 6 && !packAttempted.has(h)) {
                rootCandidateLinks.set(h, node.links)
              }
              if (node.links.length > 0 && walkedInterior.length < 4096) walkedInterior.push(h)
              for (const link of node.links) if (!seen.has(link)) want.push(link)
            }
          }
        }
      }
      const preferPeersNow = progress?.idle !== true && this.#hasPeerNodes() && this.#now() < this.#peerPreferredUntil
      // Trigger A: Pre-indexed cold root (e.g. a package library `chronolog-tree/v1` whose root
      // node was already fetched alone, now faulted whole with `[fileHash, treeRoot]` or `[treeRoot]`).
      if (packEligible && !preferPeersNow && rootCandidateLinks.size > 0) {
        const coldRoots: string[] = []
        for (const [rootHash, links] of rootCandidateLinks) {
          if (packAttempted.has(rootHash) || isWhole(rootHash)) continue
          const sampleCount = Math.min(8, links.length)
          const step = Math.max(1, Math.floor(links.length / sampleCount))
          const sample: string[] = []
          for (let i = 0; i < links.length && sample.length < sampleCount; i += step) sample.push(links[i]!)
          const held = await cas.getMany(sample, 'public', { view: true })
          const hitCount = held.reduce((n, item) => n + (item !== null ? 1 : 0), 0)
          if (hitCount * 4 < sample.length) coldRoots.push(rootHash)
        }
        rootCandidateLinks.clear()
        if (coldRoots.length > 0) {
          await applyPackedRoots(coldRoots, todo)
        }
      }
      if (todo.length === 0) continue
      // Trigger B: Multi-node cold subgraph discovered after round 0 (e.g. cold > 2 MiB package,
      // `/www` bundle, `chronolog-blob/v1`, `linkRoot`, machine ROM, or VFS snapshot).
      if (packEligible && !preferPeersNow && todo.length >= 6 && roundHits * 4 <= todo.length) {
        const remainingRoots = [...initialRoots].filter(r => !packAttempted.has(r) && !isWhole(r))
        if (remainingRoots.length > 0) {
          await applyPackedRoots(remainingRoots, todo)
          if (todo.length === 0) continue
        }
      }
      const currentRound = round++
      // Split large missing-hash sets into deterministic slices and fetch in parallel
      // for demand reads so every chunk hits edge/CDN immutable caches with zero Durable Object reads.
      // Idle prefetch runs strictly serial (concurrency 1, smaller 8-hash slices) and forwards its
      // AbortSignal to the HTTP client so any foreground read/write/sync preempts and cancels it
      // immediately instead of fighting 6 background streams for WAN bandwidth.
      todo.sort()
      const isIdle = progress?.idle === true
      const fallback = this.#hasContentFallback()
      const nodes: { hash: string; bytes: Uint8Array; partition: 'public' }[] = []
      const answered = new Set<string>()
      // Asked for and not taken from the host: absent there, or its bytes do not hash to the name
      const missing = new Set<string>()
      const state: { refused: string | null } = { refused: null }
      /** Nodes whose bytes are known to be what they are called. */
      const take = (found: readonly { readonly hash: string; readonly bytes: Uint8Array }[]): void => {
        for (const { hash, bytes } of found) {
          if (answered.has(hash)) continue
          answered.add(hash)
          seen.add(hash)
          missing.delete(hash)
          nodes.push({ hash, bytes, partition: 'public' })
        }
      }
      // A host that fails leaves its slices to the fallback sources (peers, other hosts), if any
      let hostError: Error | null = null
      let hostTodo = todo
      let askedPeersFirst = false
      // When a connected peer recently served nodes absent at the host (e.g. a peer-pushed entry
      // whose background R2 upload is still in flight), ask peers first on demand reads to stream
      // the remaining pages directly over WebRTC without paying a host `absent` RTT per round.
      if (!isIdle && this.#hasPeerNodes() && this.#now() < this.#peerPreferredUntil) {
        askedPeersFirst = true
        const fromPeers = await this.#contentFromPeers(cas, todo, progress?.signal)
        take(fromPeers)
        hostTodo = todo.filter(h => !answered.has(h))
        if (fromPeers.length > 0 && hostTodo.length === 0) {
          this.#peerPreferredUntil = this.#now() + 4_000
        } else if (fromPeers.length === 0) {
          // Peers did not hold this tree (e.g. a cold CDN asset); resume host-first immediately.
          this.#peerPreferredUntil = 0
        }
      }
      const activePrefetch = isIdle && progress?.idlePriority === 'active'
      const explicitPrefetch = isIdle && progress?.idlePriority === 'explicit'
      const FETCH_SLICE_HASHES = !isIdle || activePrefetch ? 64 : explicitPrefetch ? 32 : 8
      const FETCH_CONCURRENCY = !isIdle ? 8 : activePrefetch ? 6 : explicitPrefetch ? 4 : 1
      const slices: string[][] = []
      if (host !== null) {
        for (let i = 0; i < hostTodo.length; i += FETCH_SLICE_HASHES) slices.push(hostTodo.slice(i, i + FETCH_SLICE_HASHES))
      } else {
        for (const h of hostTodo) missing.add(h)
      }
      const results = new Array<Awaited<ReturnType<LogServiceApi['getContent']>>>(slices.length)
      let cursor = 0
      // Following links: each answer also carries what its nodes link, breadth first, as far as its
      // byte budget goes, so a cold tree takes about one answer per budget instead of one per level.
      // In `adaptive` mode (demand-faulted roots like process checkpoints), single-root headers
      // (depth 0 checkpoint -> depth 1 ramRoot) probe without closure (~2 KiB); once fanout expands,
      // per-round `roundHits` distinguishes cold heaps (stream closure in parallel 2 MiB chunks) from
      // warm CoW deltas (closure stays off so we fetch only dirty branches). Wide leaf frontiers at
      // depth >= 2 (`hostTodo.length >= FETCH_SLICE_HASHES`) already fill each 64-hash GET slice
      // without server-side link decompression.
      const isProbingHeader = progress?.closure === 'adaptive' && currentRound <= 1 && hostTodo.length <= 2
      const isDelta = roundHits >= 2 && roundHits * 2 >= hostTodo.length
      const isWideFrontier = currentRound >= 2 && hostTodo.length >= FETCH_SLICE_HASHES
      const closure = progress?.links !== false
        && progress?.closure !== false
        && !isDelta
        && !isProbingHeader
        && !isWideFrontier
      const ingestSlice = async (index: number, got: Awaited<ReturnType<LogServiceApi['getContent']>>, flushImmediately: boolean): Promise<void> => {
        for (const h of got.absent) missing.add(h)
        const inflate = { inflated: 0 }
        // An answer carries only what it was asked for and what a node before it in the answer links.
        const allowed = new Set(slices[index])
        const requested = new Set(slices[index])
        let dropped = false
        const uncached: { readonly index: number; readonly hash: string; readonly body: Uint8Array }[] = []
        const cachedNodes = new Map<number, { readonly links: readonly string[] }>()
        if (roundHits > 0) {
          const extraIndices: number[] = []
          const extraHashes: string[] = []
          for (const [at, n] of got.nodes.entries()) {
            if (!requested.has(n.hash)) {
              extraIndices.push(at)
              extraHashes.push(n.hash)
            }
          }
          const checks = extraHashes.length > 0 ? await cas.getMany(extraHashes, 'public', { view: true }) : []
          const heldByIndex = new Map<number, { readonly links: readonly string[] }>()
          for (let i = 0; i < extraIndices.length; i++) {
            const held = checks[i] ?? null
            if (held !== null) heldByIndex.set(extraIndices[i]!, held)
          }
          for (const [at, n] of got.nodes.entries()) {
            const held = heldByIndex.get(at)
            if (held !== undefined) {
              cachedNodes.set(at, held)
              continue
            }
            uncached.push({ index: at, hash: n.hash, body: n.encoded })
          }
        } else {
          for (const [at, n] of got.nodes.entries()) uncached.push({ index: at, hash: n.hash, body: n.encoded })
        }
        // Every uncached node of the answer inflated, then hashed in one batch (WebCrypto in a browser)
        const plainList = uncached.length > 0
          ? await plainCasTransferBodies(uncached.map(u => ({ hash: u.hash, body: u.body })), cas.maxChunkBytes + 65_536, inflate)
          : []
        const plainByIndex = new Map<number, Uint8Array>()
        for (let i = 0; i < uncached.length; i++) plainByIndex.set(uncached[i]!.index, plainList[i]!)
        const sliceNodes: { hash: string; bytes: Uint8Array; partition: 'public' }[] = []
        for (const [at, n] of got.nodes.entries()) {
          if (!allowed.has(n.hash)) {
            // A node linked only by a refused one is left for the next round
            if (dropped) continue
            throw new Error('CONTENT_FETCH_RESPONSE_INVALID')
          }
          const cachedNode = cachedNodes.get(at)
          if (cachedNode !== undefined) {
            this.#at.holds.add(n.hash)
            if (closure) for (const link of cachedNode.links) allowed.add(link)
            answered.add(n.hash)
            seen.add(n.hash)
            if (progress?.links !== false) for (const link of cachedNode.links) if (!seen.has(link)) want.push(link)
            continue
          }
          const bytes = plainByIndex.get(at)!
          if (!casNodeNamed(n.hash, bytes)) {
            state.refused ??= n.hash
            dropped = true
            if (requested.has(n.hash)) missing.add(n.hash)
            continue
          }
          // Named by its hash just above, and the store decodes it in full: here only its links are read
          const nodeLinks = trustedCasNodeLinks(bytes)
          this.#at.holds.add(n.hash)
          this.#unnamed.learn(n.hash, nodeLinks)
          if (closure) for (const link of nodeLinks) allowed.add(link)
          if (answered.has(n.hash)) continue
          answered.add(n.hash)
          seen.add(n.hash)
          const item = { hash: n.hash, bytes, partition: 'public' as const }
          sliceNodes.push(item)
          if (!flushImmediately) nodes.push(item)
        }
        if (flushImmediately) await keep(sliceNodes)
      }
      const workers = Array.from({ length: Math.min(FETCH_CONCURRENCY, slices.length) }, async () => {
        while (cursor < slices.length && progress?.yielded?.aborted !== true) {
          progress?.signal?.throwIfAborted()
          const index = cursor++
          let got: Awaited<ReturnType<LogServiceApi['getContent']>>
          try {
            got = await this.#getContentOnce(publicNames(slices[index]!), closure, isIdle, progress?.signal, untilStored, progress?.maxBytes)
          } catch (error) {
            if (!fallback || progress?.signal?.aborted === true) throw error
            hostError ??= error instanceof Error ? error : new Error("CONTENT_HOST_FAILED", { cause: error })
            got = { nodes: [], absent: slices[index]! }
          }
          if (isIdle) {
            // Flush each completed idle slice to CAS immediately so foreground preemption never
            // discards already-downloaded nodes or forces O(N^2) re-downloads from slice 0.
            await ingestSlice(index, got, true)
          } else {
            results[index] = got
          }
        }
      })
      await Promise.all(workers)
      goOn()
      if (!isIdle) {
        for (const [index, got] of results.entries()) {
          await ingestSlice(index, got, false)
        }
      }
      if (missing.size > 0) {
        // The host lacks them, is down, or sent other bytes: ask the peers and other sources.
        // Even if peers were queried first, re-asking peers after a host round trip catches nodes
        // that finished flushing on a peer while the host query was in flight.
        const taken = fallback ? await this.#contentFromSources(cas, publicNames([...missing].sort()), progress?.signal, false) : []
        if (!askedPeersFirst && hostError === null && state.refused === null && taken.length > 0 && this.#hasPeerNodes()) {
          // Host reported absent while a peer held the nodes (e.g. peer's R2 upload still in flight):
          // prefer direct peer transfer for the next few seconds so subsequent rounds skip host-absent RTTs.
          this.#peerPreferredUntil = this.#now() + 4_000
        }
        take(taken)
        // When a demand read misses at both host (absent, no host error) and linked peers, a peer
        // may still be finishing a background R2 upload for an entry it just pushed over WebRTC.
        // Retry briefly (peers + host) before failing with CONTENT_MISSING.
        if (missing.size > 0 && !isIdle && progress?.bestEffort !== true && hostError === null && state.refused === null && this.#hasPeerNodes()) {
          for (const waitMs of [250, 750]) {
            if (missing.size === 0) break
            await new Promise<void>((resolve, reject) => {
              if (progress?.signal?.aborted) { reject(progress.signal.reason ?? new DOMException('Aborted', 'AbortError')); return }
              const onAbort = () => { clearTimeout(timer); reject(progress?.signal?.reason ?? new DOMException('Aborted', 'AbortError')) }
              const timer = setTimeout(() => { progress?.signal?.removeEventListener('abort', onAbort); resolve() }, waitMs)
              ;(timer as { unref?: () => void }).unref?.()
              progress?.signal?.addEventListener('abort', onAbort, { once: true })
            })
            const retryHashes = [...missing].sort()
            take(await this.#contentFromSources(cas, publicNames(retryHashes), progress?.signal, false))
            if (missing.size > 0 && host !== null) {
              const hostRetry = await this.#getContentOnce(publicNames([...missing].sort()), false, false, progress?.signal).catch(() => null)
              if (hostRetry !== null && hostRetry.nodes.length > 0) {
                const inflate = { inflated: 0 }
                const plain = await plainCasTransferBodies(hostRetry.nodes.map(n => ({ hash: n.hash, body: n.encoded })), cas.maxChunkBytes + 65_536, inflate)
                take(hostRetry.nodes.map(({ hash }, i) => ({ hash, bytes: plain[i]! })).filter(({ hash, bytes }) => missing.has(hash) && casNodeNamed(hash, bytes)))
              }
            }
          }
        }
        if (missing.size > 0 && progress?.bestEffort !== true) {
          // One that nobody has takes nothing from the others that came
          await keep(nodes)
          stored()
          // Set by the workers above, which flow analysis does not see
          const failure = hostError as Error | null
          if (failure !== null) throw failure
          const first = [...missing].sort()[0]!
          if (first === state.refused) throw new Error(`CAS_NODE_HASH_MISMATCH:${first}`)
          throw new Error(`CONTENT_MISSING:${first}`)
        }
      }
      if (missing.size > 0 || state.refused !== null) hadIncomplete = true
      if (shown !== null) for (const n of nodes) {
        const node = decodeCasNode(n.bytes)
        shown.node(n.hash, node.bytes.byteLength, node.links, true)
      }
      shown?.flush()
      await keep(nodes)
      stored()
      // An answer stops at its byte budget: ask again for the rest (except unavailable hashes in best-effort mode)
      for (const h of todo) if (!answered.has(h) && !missing.has(h)) { seen.delete(h); want.push(h) }
    }
    // A sweep or rollback can remove nodes we visited before the last await.
    if (!hadIncomplete && trackComplete) {
      cas.noteWhole([...walkedInterior, ...initialRoots], began)
      // A walk of many nodes is worth a line for the next page
      if (seen.size >= 256) void cas.keepWhole(1).catch(() => {})
    }
    return fetched
  }

  /** Timestamp until which demand reads ask connected WebRTC peers before the host. */
  #peerPreferredUntil = 0

  /** Whether any linked peer supports direct public CAS node transfer (`fetchNodes`). */
  #hasPeerNodes(): boolean {
    for (const peer of this.#bodyPeers) if (peer.fetchNodes !== undefined) return true
    return false
  }

  /** Whether a content read that misses at the host has anywhere else to ask. */
  #hasContentFallback(): boolean {
    return this.#hasPeerNodes() || this.#otherHosts().length > 0
  }

  /** Content that this device asks for without saying for which log. */
  readonly #unnamed = new UnnamedContent()

  /** This image (a content hash), and all it links, belongs to no log: from here on it is asked for without saying which log is read, where a host gives that. */
  async imageNamed(hash: string): Promise<void> {
    const cas = this.#modulePrograms?.options.cas
    if (cas !== undefined) await this.#unnamed.root(cas, hash)
  }

  readonly #hostsByAddress = new Map<string, LogServiceApi>()
  readonly #restingUntil = new WeakMap<LogServiceApi, number>()
  /** What one of the other hosts has of `hashes`. One that fails is left alone for a minute, so that nobody waits for it at each node. */
  async #atOtherHost(api: LogServiceApi, ...asked: Parameters<LogServiceApi['getContent']>): Promise<ContentAnswer | null> {
    if ((this.#restingUntil.get(api) ?? 0) > this.#now()) return null
    try { return await api.getContent(...asked) } catch (err) {
      if (asked[2]?.signal?.aborted === true) throw err
      this.#restingUntil.set(api, this.#now() + 60_000)
      return null
    }
  }

  /** The hosts that the log lists beside the one in use, in their order. */
  #otherHosts(): readonly { readonly api: LogServiceApi; readonly keeps: LogHost['keeps'] }[] {
    const first = this.#firstHost, listed = this.#authorityView?.latest().registers.hosts ?? []
    return listed.flatMap(({ address, keeps }) => {
      if (address === this.host?.url || (address !== first?.url && first?.at === undefined)) return []
      let api = address === first.url ? first : this.#hostsByAddress.get(address)
      if (api === undefined) this.#hostsByAddress.set(address, api = this.#metered(first.at!(address)))
      return [{ api, keeps }]
    })
  }

  /** `host`'s answer to a request for content. What belongs to no log is asked for without naming one, from whoever gives that, and by the log only where nobody has it. */
  async #askContent(host: LogServiceApi, hashes: readonly PublicName[], options: NonNullable<Parameters<LogServiceApi['getContent']>[2]>): Promise<ContentAnswer> {
    const nodes: ContentAnswer['nodes'][number][] = []
    let left: readonly PublicName[] = this.#unnamed.size === 0 ? [] : hashes.filter(hash => this.#unnamed.has(hash))
    const own = left.length === 0 ? hashes : hashes.filter(hash => !this.#unnamed.has(hash))
    if (left.length > 0) for (const api of [...this.#at.givesContent ? [host] : [], ...this.#otherHosts().flatMap(h => (h.keeps === 'content' ? [h.api] : []))]) {
      const answer = await this.#atOtherHost(api, null, left, options)
      if (answer === null) continue
      nodes.push(...answer.nodes)
      left = publicNames(answer.absent)
      if (left.length === 0) break
    }
    if (left.length === 0 && own.length === 0) return { nodes, absent: [] }
    const answer = await host.getContent(this.logId, [...own, ...left], options)
    return nodes.length === 0 ? answer : { nodes: [...nodes, ...answer.nodes], absent: answer.absent }
  }

  /** Fetch public content nodes from linked peers using bounded parallel `node-want` slices. */
  async #contentFromPeers(cas: ContentAddressedStore, hashes: readonly string[], signal?: AbortSignal, readers = false): Promise<{ hash: string; bytes: Uint8Array }[]> {
    const peers = [...this.#bodyPeers].filter(peer => peer.fetchNodes !== undefined && (!readers || peer.readsAll?.() === true))
    if (peers.length === 0 || hashes.length === 0) return []
    const left = new Set(hashes)
    const out: { hash: string; bytes: Uint8Array }[] = []
    const opts = signal === undefined ? {} : { signal }
    const slices: string[][] = []
    for (let i = 0; i < hashes.length; i += CONTENT_SOURCE_HASHES) slices.push(hashes.slice(i, i + CONTENT_SOURCE_HASHES))
    const take = (answer: readonly { readonly hash: string; readonly encoded: Uint8Array }[]) => {
      const inflate = { inflated: 0 }
      for (const n of answer) {
        if (!left.has(n.hash)) continue
        let bytes: Uint8Array
        try { bytes = plainCasTransferBody(n.hash, n.encoded, cas.maxChunkBytes + 65_536, inflate) } catch { continue }
        if (!casNodeNamed(n.hash, bytes)) continue
        left.delete(n.hash)
        out.push({ hash: n.hash, bytes })
      }
    }
    let cursor = 0
    const PEER_SLICE_CONCURRENCY = 4
    const workers = Array.from({ length: Math.min(PEER_SLICE_CONCURRENCY, slices.length) }, async () => {
      while (cursor < slices.length) {
        signal?.throwIfAborted()
        const slice = slices[cursor++]!.filter(h => left.has(h))
        if (slice.length === 0) continue
        const answers = await Promise.all(peers.map(peer => peer.fetchNodes!(slice, opts).catch(() => [])))
        for (const answer of answers) take(answer)
      }
    })
    await Promise.all(workers)
    return out
  }

  /**
   * Public content nodes of `hashes` from the linked peers, all asked at once, then from the other
   * hosts that the log lists, in their order, for what is still missing. A node is taken only when its bytes hash to its
   * name; the rest of a source's answer is dropped and the next source asked.
   */
  async #contentFromSources(cas: ContentAddressedStore, hashes: readonly PublicName[], signal?: AbortSignal, skipPeers = false): Promise<{ hash: string; bytes: Uint8Array }[]> {
    const left = new Set<string>(hashes)
    const out: { hash: string; bytes: Uint8Array }[] = []
    const opts = signal === undefined ? {} : { signal }
    const take = (answer: readonly { readonly hash: string; readonly encoded: Uint8Array }[]) => {
      const inflate = { inflated: 0 }
      for (const n of answer) {
        if (!left.has(n.hash)) continue
        let bytes: Uint8Array
        try { bytes = plainCasTransferBody(n.hash, n.encoded, cas.maxChunkBytes + 65_536, inflate) } catch { continue }
        if (!casNodeNamed(n.hash, bytes)) continue
        left.delete(n.hash)
        out.push({ hash: n.hash, bytes })
      }
    }
    const ask = async (get: (hashes: readonly PublicName[]) => Promise<readonly { readonly hash: string; readonly encoded: Uint8Array }[]>) => {
      for (let i = 0; i < hashes.length && left.size > 0; i += CONTENT_SOURCE_HASHES) {
        signal?.throwIfAborted()
        const slice = hashes.slice(i, i + CONTENT_SOURCE_HASHES).filter(h => left.has(h))
        if (slice.length === 0) continue
        try { take(await get(slice)) } catch (error) { if (signal?.aborted === true) throw error }
      }
    }
    if (!skipPeers) {
      const fromPeers = await this.#contentFromPeers(cas, hashes, signal)
      for (const n of fromPeers) {
        if (!left.has(n.hash)) continue
        left.delete(n.hash)
        out.push(n)
      }
    }
    for (const { api, keeps } of this.#otherHosts()) {
      if (left.size === 0) break
      await ask(async slice => (await this.#atOtherHost(api, keeps === 'all' ? this.logId : null, slice, { encodings: ['deflate-raw'], ...opts }))?.nodes ?? [])
    }
    return out
  }

  /**
   * A public content node this device holds, as its stored encoding, for a linked peer that asks
   * (`PeerFactLink`'s node lane): only what is already in this device's store, never fetched for it.
   */
  async peerContentNode(hash: string): Promise<Uint8Array | null> {
    if (!CAS_HEX.test(hash)) return null
    let node = await this.#modulePrograms?.options.cas.get(hash, 'public').catch(() => null) ?? null
    // A part of a state, which only readers of its domain can open
    for (const domain of this.#domainSpecs.keys()) node ??= (await this.#states.parts(domain).read([hash]))[0] ?? null
    return node === null ? null : encodeCasNode(node.bytes, node.links)
  }

  /**
   * Read `length` bytes at `offset` of a public blob (`cas:sha256-…` or its hash), fetching from the
   * log only the nodes on the paths to those bytes, one node at a time: a 258-byte header of a
   * 16 MiB file costs its root, one branch per level and one chunk. Past the end it returns fewer
   * bytes. Throws `CONTENT_MISSING:<hash>` when the log does not hold a node it needs.
   */
  async readContentRange(ref: string, offset: number, length: number, localOnly = false, isPublic = false): Promise<Uint8Array> {
    if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 0) throw new Error('CONTENT_RANGE_INVALID')
    const root = ref.startsWith('cas:sha256-') ? ref.slice('cas:sha256-'.length) : ref
    if (!/^[0-9a-f]{64}$/u.test(root)) throw new Error('CONTENT_REF_INVALID')
    const cas = this.#modulePrograms?.options.cas
    if (cas === undefined) throw new Error('CONTENT_FETCH_UNAVAILABLE')
    const tried = new Set<string>()
    const MISSING = new Error('CONTENT_RANGE_MISSING')
    for (;;) {
      let missing: string | null = null
      try {
        const reader = openBlobDagSync(cas, root, 'public', hash => { missing = hash; throw MISSING })
        const out = new Uint8Array(Math.min(length, Math.max(0, reader.byteLength - offset)))
        reader.readInto(offset, out)
        return out
      } catch (err) {
        if (err !== MISSING || missing === null) throw err
      }
      const hash: string = missing
      if (tried.has(hash)) throw new Error(`CONTENT_MISSING:${hash}`)
      tried.add(hash)
      if (localOnly) {
        if (!await cas.ensureLoaded(hash, 'public', { prefetch: false })) throw new Error(`CONTENT_MISSING:${hash}`)
      } else await this.fetchContent([hash], undefined, { links: false, isPublic })
    }
  }

  /**
   * Ask the log for content nodes as it stores them (`getContent`), sharing the requests in flight:
   * the one path every content read of this session takes (folds, queries, the application's
   * content store), so each node is asked for once.
   */
  requestContent(hashes: readonly string[]): Promise<ContentAnswer> {
    return this.#askContentNamed(hashes)
  }

  /** Those of `hashes` that a service may be asked for: in a log with private domains, those whose names it knows anyway. */
  askable(hashes: readonly string[]): Promise<readonly PublicName[]> { return this.#states.askable(hashes) }

  /** A blob in one answer, if the service knows its name. */
  async #blobOf(host: LogServiceApi, ...[hash, options]: BlobAsked): Promise<Response | null> {
    const [name] = await this.#states.askable([hash])
    return name === undefined ? null : host.fetchBlob!(this.logId, name, options)
  }

  readonly #contentAbsent = new Set<string>()
  #contentHeard({ nodes, absent }: ContentAnswer): void {
    for (const h of absent) this.#contentAbsent.add(h)
    for (const n of nodes) this.#contentAbsent.delete(n.hash)
  }
  /** Whether the service said it doesn't have the content `hash` when it was last asked. No answer is no such word. */
  contentAbsent(hash: string): boolean { return this.#contentAbsent.has(hash) }

  /** Content requests in flight, by node: a second reader of a node waits for the first one's answer. */
  readonly #contentInFlight = new Map<string, SharedRequest<ContentAnswer>>()

  /**
   * Ask the log for `hashes`, sharing the requests already in flight for any of them: concurrent
   * folds and reads of one open (two domains binding one module, a fold and a query faulting one
   * page) fetch each node once. With `closure`, this request's own answer also carries what its
   * nodes link (`getContent`'s closure answer). The answer holds this request's own answer whole
   * and, from requests it joined, only the nodes it asked for: a reader admits a node only when it
   * asked for it or a node before it links it, and what a joined answer linked is fetched next.
   * With `untilStored`, whoever asks between the answer and the store still joins: it gets a function to call once the nodes are stored.
   */
  #getContentOnce(hashes: readonly PublicName[], closure = false, idle = false, signal?: AbortSignal, untilStored?: (release: () => void) => void, maxBytes?: number): Promise<ContentAnswer> {
    const host = this.host
    if (host === null) return Promise.reject(new Error('SESSION_NO_HOST'))
    if (signal?.aborted) return Promise.reject(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'))
    const joined = new Set<SharedRequest<ContentAnswer>>()
    const fresh: PublicName[] = []
    for (const h of hashes) {
      const inFlight = this.#contentInFlight.get(h)
      if (inFlight?.left === false) joined.add(inFlight)
      else if (!fresh.includes(h)) fresh.push(h)
    }
    let own: SharedRequest<ContentAnswer> | null = null
    if (fresh.length > 0) {
      // Idle fetches stay registered in `#contentInFlight` without mid-flight HTTP abort so a
      // foreground fold/run that needs the same hash joins the in-flight request instead of
      // fetching it twice; serial concurrency=1 and 8-hash slices ensure at most one small
      // request is ever in flight when preempted.
      const mayLeave = !idle && signal !== undefined
      const request = new SharedRequest<ContentAnswer>(async stop => {
        const options = { encodings: ['deflate-raw'], ...(closure ? { closure: true } : {}), ...(maxBytes !== undefined ? { maxBytes } : {}), ...(mayLeave ? { signal: stop } : {}) }
        if (idle) this.#idleRequests.add(options)
        try {
          const answer = await this.#askContent(host, fresh, options)
          // What a host leaves out is asked for again: one that leaves out everything would be asked forever
          if (answer.nodes.length === 0 && answer.absent.length === 0) throw new Error('CONTENT_FETCH_NO_PROGRESS')
          this.#contentHeard(answer)
          for (const n of answer.nodes) {
            if (n.partition === 'public') this.#at.holds.add(n.hash)
          }
          const came = new Set<string>(untilStored === undefined ? [] : answer.nodes.map(n => n.hash))
          done(fresh.filter(h => !came.has(h)))
          untilStored?.(() => { done(fresh) })
          return answer
        } catch (error) { done(fresh); throw error }
      })
      const done = (of: readonly string[]) => { for (const h of of) if (this.#contentInFlight.get(h) === request) this.#contentInFlight.delete(h) }
      own = request
      for (const h of fresh) this.#contentInFlight.set(h, request)
    }
    // An idle fetch lets its request go on, for whoever needs the same: they are small, and one at a time
    const wait = (request: SharedRequest<ContentAnswer>): Promise<ContentAnswer> => request.join(idle ? undefined : signal)
    if (joined.size === 0) return wait(own!)
    return Promise.all([own === null ? null : wait(own), ...[...joined].map(wait)]).then(([mine, ...others]) => {
      const wanted = new Set<string>(hashes)
      const seen = new Set<string>()
      const keep = (n: ContentAnswer['nodes'][number]) => !seen.has(n.hash) && seen.add(n.hash) !== undefined
      // Joined nodes first, each one asked for; then this request's own answer, in its order
      const nodes = [...others.flatMap(a => a.nodes).filter(n => wanted.has(n.hash) && keep(n)), ...(mine?.nodes ?? []).filter(keep)]
      return { nodes, absent: [...new Set([...(mine?.absent ?? []), ...others.flatMap(a => a.absent)])].filter(h => wanted.has(h)) }
    })
  }

  readonly #publishingRoots = new Map<string, Promise<number>>()

  /** Record public CAS hashes already confirmed held whole by the host (e.g. from `holdsContent`). */
  noteHostHolds(hashes: Iterable<string>): void {
    for (const h of hashes) this.#at.holds.add(h)
  }

  /** Put public content (each root and everything it links) on the host for the log. */
  async publishContent(roots: readonly string[]): Promise<number> {
    this.#assertOpen()
    const cas = this.#modulePrograms?.options.cas
    if (cas === undefined) throw new Error('SESSION_NO_MODULE_STORE')
    if (!this.host) throw new Error('SESSION_NO_HOST')
    for (const hash of roots) if (await cas.getRaw(hash, 'public') === null && await cas.getRaw(hash, 'private') !== null) throw new Error(`CONTENT_NOT_PUBLIC:${hash}`)
    // Coalesce concurrent uploads of the exact same root (e.g. background content.put + entry push)
    // so neither waits for a duplicate putContent round trip. Preempt idle prefetch so uploads
    // never fight background downloads for WAN bandwidth.
    if (roots.length === 1) {
      const only = roots[0]!
      const existing = this.#publishingRoots.get(only)
      if (existing !== undefined) return existing
      const run = this.#requested(() => this.#publishContentChecked(cas, this.host!, roots))
      this.#publishingRoots.set(only, run)
      try { return await run } finally {
        if (this.#publishingRoots.get(only) === run) this.#publishingRoots.delete(only)
      }
    }
    const inFlight = roots.map(r => this.#publishingRoots.get(r)).filter((p): p is Promise<number> => p !== undefined)
    if (inFlight.length > 0) await Promise.allSettled(inFlight)
    return this.#requested(() => this.#publishContentChecked(cas, this.host!, roots))
  }

  /** Bring the state of `domain` whose top part this is to the service: the parts it lacks, and of the content they name what it lacks. */
  async publishState(name: string, top: string): Promise<number> {
    const domain = this.domainOf(name)
    this.#assertOpen()
    const host = this.host, cas = this.#modulePrograms?.options.cas
    if (host === null) throw new Error('SESSION_NO_HOST')
    if (cas === undefined) throw new Error('SESSION_NO_MODULE_STORE')
    // Content that this device never read and the service lacks: whoever has it gives it (`NamedContent`)
    return this.#requested(() => this.#publishContentChecked(this.#withParts(domain, cas), host, [top]))
  }

  /** What this device can send of a private domain: the nodes that lie sealed with the parts of its state, and content in the clear. */
  #withParts(domain: string, cas: ContentAddressedStore): ContentToSend {
    const parts = this.#states.parts(domain)
    return {
      getMany: async (asked, _partition, options) => {
        const nodes = await parts.read(asked), others = asked.filter((_, i) => nodes[i] === null), open = others.length === 0 ? [] : await cas.getMany(others, 'public', options)
        return nodes.map(node => node ?? open.shift()!)
      },
      leafSize: (hash, partition) => cas.leafSize(hash, partition),
      getTransferBodies: async (asked, encoding, options) => {
        const nodes = await parts.read(asked), others = asked.filter((_, i) => nodes[i] === null), bodies = others.length === 0 ? [] : [...await cas.getTransferBodies(others, encoding, options)]
        return nodes.map(node => {
          if (node === null) return bodies.shift()!
          const body = encodeCasNode(node.bytes, node.links)
          return { ok: true, value: { body, plainByteLength: body.byteLength } } as const
        })
      },
    }
  }

  /** Sends what the claims of entries name that the service has by now. The writes are done, so nobody waits for it, and what fails is let go: whoever looks for it runs the step. */
  #publishResults(domain: string, entries: readonly LogEntry[]): void {
    const cas = this.#modulePrograms?.options.cas, label = domainLabel(this.#domainSpecs.get(domain))!, source = cas === undefined ? null : label === 'public' ? cas : this.#withParts(domain, cas)
    const results = entries.map(entry => [domain, entry.copy, claimedContent(entry, label)] as const).filter(([, , roots]) => roots.length > 0)
    if (source === null || results.length === 0) return
    void this.#whileOpen(() => this.#requested(async () => {
      for (const result of results) if (this.host !== null) await this.#publishContentChecked(source, this.host, result[2], [result])
    })).catch(() => { perfCount('session.results.not-sent') })
  }

  /** Only what the host does not hold yet goes out, and what it then names as missing (`NamedContent`). */
  async #publishContentChecked(cas: ContentToSend, host: LogServiceApi, roots: readonly string[], results?: PutContentBody['results']): Promise<number> {
    // A machine's next state shares all but a few pages with the one the host already took, so the walk stops at every
    // subtree it took before. A large new graph first asks the host what it holds whole (an image shared by its pages): none of that is sent
    const { contentToPublish, namedMissing } = await contentProbe()
    const { here, elsewhere, named: byPrograms } = await contentToPublish(cas, roots, this.#at.holds, this.#contentProbe(host))
    this.#programsName(byPrograms)
    let sent = 0
    for (let named: NamedContent | null = null, next = here; ;) {
      try {
        // What came with roots that were refused stays there, so it isn't sent again
        sent += next.length
        await this.#putNodes(cas, host, next, results === undefined ? roots : [], results)
        // Closed under links: the host found all that lies under the roots
        for (const hash of [...here, ...elsewhere]) this.#at.holds.add(hash)
        return sent
      } catch (err) {
        const missing = namedMissing(err)
        if (missing === null) throw err
        named ??= await this.#named(cas, roots)
        const more = await named.take(missing, this.#contentProbe(host))
        if ('why' in more) throw new Error(`${errorMessage(err)}; ${more.why}`, { cause: err })
        this.#at.holds.clear()
        next = more
      }
    }
  }

  /** What programs that this device put on the log only name, as an image (`contentNamedIn`), until the service has it. True: it said that it hasn't. */
  readonly #namedByPrograms = new Map<string, boolean>()
  #askedNamedMs = 0
  /**
   * Content (hashes) without which no other device can run a program that this device put on the log, and which the service lacks. The
   * program is accepted all the same: the content may come later, from whoever has it (`publishContent`).
   */
  get hostLacks(): readonly string[] { return [...this.#namedByPrograms].flatMap(([hash, lacks]) => (lacks ? [hash] : [])) }

  #programsName(hashes: readonly string[]): void {
    const news = hashes.filter(hash => !this.#namedByPrograms.has(hash))
    if (news.length === 0) return
    for (const hash of news) this.#namedByPrograms.set(hash, false)
    this.#askedNamedMs = 0
    void this.#whileOpen(() => this.askNamed()).catch(() => { perfCount('session.named.not-asked') })
  }

  /** Ask the service whether what those programs name is there by now: at once what it wasn't asked yet, and once a minute what it lacked. */
  async askNamed(): Promise<void> {
    const host = this.host, now = this.#now()
    if (host === null || this.#namedByPrograms.size === 0 || now - this.#askedNamedMs < 60_000) return
    this.#askedNamedMs = now
    const asked = [...this.#namedByPrograms.keys()].slice(0, LOG_SERVICE_HOLDS_CONTENT_HASHES)
    let held: ReadonlySet<string>
    try { held = new Set(await this.#requested(() => this.#contentProbe(host)(asked))) } catch (err) { this.#askedNamedMs = 0; throw err }
    for (const hash of asked) if (held.has(hash)) this.#namedByPrograms.delete(hash); else this.#namedByPrograms.set(hash, true)
  }

  /** For what is being published, so that the service hears of it now in any case. */
  readonly #contentProbe = (host: LogServiceApi) => async (asked: readonly string[]): Promise<readonly string[]> => (await host.holdsContent(this.logId, publicNames(asked))).held

  /** What a host names of what lies under `roots`. A node that isn't here is fetched by itself from whoever within reach has it. */
  async #named(cas: ContentToSend, roots: readonly string[]): Promise<NamedContent> {
    return new (await import('./named-content.js')).NamedContent(cas, roots, async hashes => {
      const own = this.#modulePrograms?.options.cas
      if (own !== undefined) await this.#fetchNodesInto(own, this.host, publicNames(hashes), null, { links: false, bestEffort: true })
    })
  }

  /** Give the host `hashes`, which it named as missing from what an entry declares. Why not, when this device can do nothing more about them. */
  async #giveNamed(named: NamedContent, hashes: readonly string[]): Promise<{ readonly why: string; readonly nowhere?: true } | null> {
    const host = this.host
    if (host === null) return { why: 'there is no service' }
    const more = await named.take(hashes, this.#contentProbe(host))
    if ('why' in more) return more
    this.#at.holds.clear()
    try {
      await this.#requested(() => this.#putNodes(named.cas, host, more, []))
      return null
    } catch (err) {
      // It takes no content from this device: then the entry stays refused
      if (errorMessage(err).startsWith('CONTENT_')) return { why: `it does not take them from this device: ${errorMessage(err)}` }
      throw err
    }
  }

  /** Put these nodes on the host. `roots`: what they make whole, or none; `results`: the same for what claims name. */
  async #putNodes(cas: ContentToSend, host: LogServiceApi, hashes: readonly string[], roots: readonly string[], results?: PutContentBody['results']): Promise<void> {
    let batch: TransferredCasNode[] = []
    let bytes = 0, plainBytes = 0
    const guestCred = !this.#mayWriteIn() && this.#guestCredential !== null
      ? { accountId: this.#guestCredential.accountId, ...this.#guestCredential.attestation }
      : undefined
    // Independent immutable uploads overlap. Only the last request names roots,
    // after all prior batches have succeeded. Drain started work even on a CAS fault.
    const pending: Promise<unknown>[] = []
    const drain = async () => {
      const results = await Promise.allSettled(pending.splice(0))
      for (const r of results) if (r.status === 'rejected') throw r.reason
    }
    const flush = async (last: boolean) => {
      if (last || pending.length === 3) await drain()
      const nodes = batch
      batch = []
      bytes = 0; plainBytes = 0
      const sentBatch = this.#withHostClock(() => host.putContent(this.#request('put_content', this.logId, {
        nodes, roots: last ? [...roots] : [], ...(last && results !== undefined ? { results } : {}),
        ...(guestCred !== undefined ? { credential: guestCred } : {}),
      })))
      if (last) await sentBatch
      else {
        void sentBatch.catch(() => {}) // observed by drain, even if a read is slow
        pending.push(sentBatch)
      }
    }
    try {
      const { PUBLICATION_READS } = await contentProbe()
      // Bounded store reads, children before parents so a root never lands on the host ahead of its subtree.
      const order = [...hashes].reverse()
      for (let at = 0; at < order.length; at += PUBLICATION_READS) {
        const slice = order.slice(at, at + PUBLICATION_READS)
        const bodies = await cas.getTransferBodies(slice, 'deflate-raw', { unread: true })
        for (const [index, hash] of slice.entries()) {
          const outcome = bodies[index]!
          if (!outcome.ok) throw outcome.error
          const got = outcome.value
          if (got === null) throw new Error(`CONTENT_NOT_PUBLIC:${hash}`)
          if (batch.length > 0 && (bytes + got.body.byteLength > LOG_SERVICE_CONTENT_BATCH_BYTES ||
            plainBytes + got.plainByteLength > LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES || batch.length >= 4096)) await flush(false)
          batch.push({ hash, encoded: got.body, partition: 'public' })
          bytes += got.body.byteLength
          plainBytes += got.plainByteLength
        }
      }
      await flush(true)
    } finally { await Promise.allSettled(pending) }
  }

  /**
   * Prepare a small fresh public CAS diff (`<= 64` nodes, `<= 256 KiB` compressed) to ride inline
   * on `submitEntries` in 1 RTT (skipping both `holdsContent` and a separate `putContent` call).
   * Returns `{ kind: 'none' }` when all roots are already held, `{ kind: 'inline', ... }` when
   * small enough to piggyback, or `{ kind: 'separate' }` when large (fall back to `putContent`).
   */
  async #prepareInlineDeclaredContent(
    domain: string,
    entries: readonly LogEntry[],
  ): Promise<{ readonly kind: 'none' } | { readonly kind: 'separate' } | { readonly kind: 'inline'; readonly request: PutContentRequest; readonly hashes: readonly string[]; readonly results: boolean }> {
    const own = this.#modulePrograms?.options.cas
    if (own === undefined || !this.host) return { kind: 'none' }
    if (this.publishContent !== LogSession.prototype.publishContent) return { kind: 'separate' }
    const roots = await (await authoring()).unpublishedDeclaredRoots(this.#authoringAccess, domain, entries), label = domainLabel(this.#domainSpecs.get(domain))!
    const claimed = entries.map(entry => [domain, entry.copy, claimedContent(entry, label)] as const).filter(([, , named]) => named.length > 0)
    // What the claims name goes with the writes if all of it is small, otherwise after them: nobody waits for it
    if (claimed.length > 0) {
      const all = await this.#inlineContent(label === 'public' ? own : this.#withParts(domain, own), roots, claimed)
      if (all.kind === 'inline') return all
    }
    return roots.length === 0 ? { kind: 'none' } : this.#inlineContent(own, roots, [])
  }

  async #inlineContent(cas: ContentToSend, roots: readonly string[], results: NonNullable<PutContentBody['results']>, most = results.length > 0 ? 64 * 1024 : 512 * 1024):
    Promise<{ readonly kind: 'separate' } | { readonly kind: 'inline'; readonly request: PutContentRequest; readonly hashes: readonly string[]; readonly results: boolean }> {
    const walked = await (await contentProbe()).contentToInline(cas, [...roots, ...results.flatMap(([, , named]) => named)], this.#at.holds, most)
    if (walked === null) return { kind: 'separate' }
    const { nodes } = walked
    this.#programsName(walked.named)
    const guestCred = !this.#mayWriteIn() && this.#guestCredential !== null
      ? { accountId: this.#guestCredential.accountId, ...this.#guestCredential.attestation }
      : undefined
    const request = this.#request('put_content', this.logId, {
      nodes,
      roots,
      ...(results.length > 0 ? { results } : {}),
      ...(guestCred !== undefined ? { credential: guestCred } : {}),
    })
    return { kind: 'inline', request, hashes: walked.hashes, results: true }
  }

  /**
   * Bind a topic to a pinned module on-log: puts the module and its imports on the host, then
   * settles a `bind` authority entry (needs `bind`). With no service the entry is authored here and
   * passed to peers, who fetch the content it declares from this device's store.
   *
   * A topic already bound goes through `rebindTopic` (the log refuses a `bind` that
   * would change a bound topic, `AUTHORITY_BIND_EXISTS`): nothing is submitted when it already runs
   * the program with that initial state (`submitted: false`); otherwise a `rebind` entry switches the
   * program and records a different `initialState` if one is given, and is refused
   * (`AUTHORITY_REBIND_STALE`) if another rebind settled first. The topic's live state is kept
   * either way: a binding change never re-seeds a topic.
   */
  async bindTopic(params: BindTopicParams): Promise<BindTopicResult> {
    this.#assertOpen()
    assertBindConfig(params)
    const domain = this.domainOf(namesOf(params)[0]!)
    params = await this.#nameable(domain, params)
    if (this.#authorityView?.latest().registers.bindingsOf(namesOf(params))[0] !== undefined) return this.rebindTopic(params)
    const problem = await this.#batchProblem(bindAssertion(params), domain)
    if (problem !== null) return problem
    // The binding declares what it names: the service settles it only once it holds all of it
    await this.#contentAhead(bindContent(params))
    return this.#submitAuthority([bindAssertion(params)], withApproval(params))
  }

  /**
   * Give a topic a reducer of its own, or change, seal or hand on one that this member introduced (docs/TOPIC_TREE.md). It is an ordinary write in the topic's
   * domain: needs `introduce` and `write` there, nobody is asked, and topics are introduced side by side. A new topic begins with `state`. For one that
   * is there already this names the reducer it has now (`from`), so of two changes at once one is refused (`REDUCER_STALE`).
   */
  async setReducer(params: SetReducerParams): Promise<AuthoredWrite> {
    return this.authorCommand(await this.reducerCommand(params))
  }

  /** The command of `setReducer`, for a write that has others too. The content it names is on its way to the service. */
  async reducerCommand({ topic, state, sealed, owner, below, ...program }: SetReducerParams): Promise<{ readonly topic: string; readonly command: string; readonly input: SetReducerInput; readonly content: readonly string[] }> {
    this.#assertOpen()
    assertBindConfig(program)
    const was = this.getEngine(topic).ownTopic(topic), { module } = program
    const input: SetReducerInput = {
      ...(module === undefined ? {} : { program: { module, exportName: program.exportName ?? 'default', imports: program.imports ?? {}, builtins: program.builtins ?? {}, interpreter: program.interpreter ?? DEFAULT_INTERPRETER, ...(program.config === undefined || program.config === null ? {} : { config: program.config }) } }),
      ...(module === undefined || was === undefined ? {} : { from: { programHash: was.programHash, revision: was.revision } }),
      ...(state === undefined ? {} : { state }), ...(sealed === undefined ? {} : { sealed }), ...(owner === undefined ? {} : { owner }), ...(below === undefined ? {} : { below }),
    }
    const content = contentResourceHashes([input]), isPrivate = this.#modulePrograms !== null && this.#states.epochs(this.domainOf(topic)) !== null
    if (input.program !== undefined) await this.#refuseUnreadableNeeds(topic, input.program)
    // In a private domain it goes out with the write, what is private of it as sealed copies (`authorCommand`)
    if (content.length > 0 && !isPrivate) await this.#contentAhead(content)
    return { topic, command: SET_REDUCER, input, content }
  }

  /**
   * Refuses a program whose needs nobody could read (`COMMAND_NEEDS_INVALID`) before it is signed: all its commands would be refused, by every device. The log
   * decides that for itself, so what this device can't look at here says nothing.
   */
  async #refuseUnreadableNeeds(topic: string, program: ReducerProgram): Promise<void> {
    const domain = this.domainOf(topic)
    const ref = this.#rulesAt(domain, { position: Number.MAX_SAFE_INTEGER, dateMs: this.#now() }).interpreter?.(program.interpreter) ?? null
    if (this.#modulePrograms === null || ref === null || ref === BATCH_INTERPRETER_REF) return
    const kept: KeptProgram = { ...program, interpreterHash: ref.slice('cas:sha256-'.length) }
    try {
      const made = await this.#ownProgram(bindingOfOwn({ programHash: bindingProgramHash({ ...program, interpreterRef: ref }), program: kept, revision: 0 }, domain))
      if (!isBatch(made)) await made.needsOf?.('', null, domainLabel(this.#domainSpecs.get(domain)!))
    } catch (error) {
      if (error instanceof ProgramRejectedError) throw error
    }
  }

  /**
   * Publish content for new and changed bindings together. Pack assertions in
   * input order into as few authority entries as fit. Each entry succeeds or fails
   * atomically. Unchanged, permitted bindings need no submission.
   */
  async bindTopics(list: readonly BindTopicParams[]): Promise<BindTopicResult[]> {
    this.#assertOpen()
    for (const params of list) assertBindConfig(params)
    list = await Promise.all(list.map(params => this.#nameable(this.domainOf(namesOf(params)[0]!), params)))
    const view = this.#authorityView
    const registers = view?.latest().registers
    const results: (BindTopicResult | undefined)[] = list.map(() => undefined)
    type PendingBind =
      | { readonly kind: 'bind'; readonly index: number; readonly assertion: AuthorityAssertion; readonly hashes: readonly string[] }
      | { readonly kind: 'rebind'; readonly index: number; readonly assertion: AuthorityAssertion; readonly hashes: readonly string[]; readonly programHash: string }
    const pending: PendingBind[] = []
    for (const [i, params] of list.entries()) {
      const bound = registers?.bindingsOf(namesOf(params))[0]
      if (bound !== undefined) {
        const plan = this.#planRebind(params, bound)
        const problem = 'assertion' in plan ? await this.#batchProblem(plan.assertion, bound.domain, bound) : null
        if (problem !== null || !('assertion' in plan)) results[i] = problem ?? plan as BindTopicResult
        else pending.push({ kind: 'rebind', index: i, ...plan })
      } else {
        const problem = await this.#batchProblem(bindAssertion(params), this.domainOf(namesOf(params)[0]!))
        if (problem !== null) { results[i] = problem; continue }
        pending.push({
          kind: 'bind',
          index: i,
          assertion: bindAssertion(params),
          hashes: bindContent(params),
        })
      }
    }
    if (pending.length > 0) {
      await this.#contentAhead([...new Set(pending.flatMap(item => item.hashes))])
      // Entries within a request body: half of it for the assertions leaves room for the signature
      const groups: PendingBind[][] = []
      let bytes = 0
      for (const item of pending) {
        const size = encodeLogWire(item.assertion).length
        if (groups.length === 0 || bytes + size > LOG_BATCH_BYTES / 2) { groups.push([]); bytes = 0 }
        groups.at(-1)!.push(item)
        bytes += size
      }
      for (const group of groups) {
        const res = await this.#submitAuthority(group.map(item => item.assertion))
        for (const item of group) {
          results[item.index] = item.kind === 'rebind' && res.ok
            ? { ok: true, submitted: true, programHash: item.programHash, factId: res.factId }
            : res
        }
      }
    }
    return results as BindTopicResult[]
  }

  /**
   * Rebind a bound topic to another pinned program through the log's authority (a `rebind` entry,
   * needs `bind` on the topic). The topic keeps its domain, `initialState` and state, and runs the
   * new program from the entry's authority position on. Idempotent: when the topic already runs the
   * program (same `bindingProgramHash`) nothing is submitted, for a caller holding `bind` on an
   * unsealed binding (otherwise the entry goes out and the fold refuses it, as it would any rebind). Otherwise the entry names the binding as
   * this device sees it now (`from`: program hash and revision), so a concurrent rebind that settled
   * first makes it a no-op (same program) or refuses it (`AUTHORITY_REBIND_STALE`) instead of
   * flipping the topic back, even when the topic went back to the program in between. Refusals:
   * `AUTHORITY_REBIND_UNBOUND` (no such binding: use `bindTopic`), `AUTHORITY_SEALED`,
   * `AUTHORITY_UNAUTHORIZED`. `initialState`, when given and different, replaces the binding's
   * recorded initial state; the topic's live state is kept (a rebind never re-seeds a topic).
   */
  async rebindTopic(params: BindTopicParams): Promise<RebindTopicResult> {
    this.#assertOpen()
    assertBindConfig(params)
    const bound = this.#authorityView?.latest().registers.bindingsOf(namesOf(params))[0]
    if (bound === undefined) return { ok: false, code: 'AUTHORITY_REBIND_UNBOUND', reason: `${namesOf(params).join(', ')} is not bound` }
    params = await this.#nameable(bound.domain, params)
    const plan = this.#planRebind(params, bound)
    if (!('assertion' in plan)) return plan
    const problem = await this.#batchProblem(plan.assertion, bound.domain, bound)
    if (problem !== null) return problem
    await this.#contentAhead(plan.hashes)
    const res = await this.#submitAuthority([plan.assertion], withApproval(params))
    return res.ok ? { ok: true, submitted: true, programHash: plan.programHash, factId: res.factId } : res
  }

  /** What a topic would run that is bound like this in `domain` (by default the page's): `program` is what a law is shown of, and `bound` what that is the hash of, for whoever proves or checks it. */
  programToBind({ domain = ROOT_TOPIC, ...params }: Omit<BindTopicParams, 'topic'> & { readonly domain?: string }): { readonly program: string; readonly bound: Uint8Array } {
    const { module, exportName = 'default', imports = {}, builtins = {}, config, interpreter = DEFAULT_INTERPRETER } = params
    const bound = programBytes({ module, exportName, imports, builtins, ...(config === undefined || config === null ? {} : { config }), interpreterRef: this.#registryOf(domain)(interpreter, Number.MAX_SAFE_INTEGER)?.ref ?? '' })
    return { program: bytesToHex(sha256Sync(bound)), bound }
  }

  #planRebind(params: BindTopicParams, bound: BindRegister):
    | { ok: true; submitted: false; programHash: string }
    | { assertion: BindAssertion; hashes: readonly string[]; programHash: string } {
    const program = {
      module: params.module,
      exportName: params.exportName ?? 'default',
      imports: params.imports ?? {},
      builtins: params.builtins ?? {},
      ...(params.config === undefined || params.config === null ? {} : { config: params.config }),
      interpreter: params.interpreter ?? DEFAULT_INTERPRETER,
    }
    // The interpreter as the registry names it now (the fold resolves it again where the entry lands)
    const interpreterRef = this.#registryOf(bound.domain)(program.interpreter, Number.MAX_SAFE_INTEGER)?.ref ?? ''
    const programHash = bindingProgramHash({ ...program, interpreterRef })
    const initialState = params.initialState === undefined || sameJsonValue(params.initialState, bound.initialState) ? {} : { initialState: params.initialState }
    // A no-op answered here only where the fold would call it one: it checks `bind` on the topic and
    // its seal first, so a caller without `bind`, or a sealed binding, submits and gets the fold's refusal
    const view = this.#authorityView, topics = namesOf(params)
    const mayNoOp = view !== null && topics.join() === bound.topics.join() && topics.every(t =>
      view.can(this.identity.publicKeyHex, 'bind', `topic:${t}`, Number.MAX_SAFE_INTEGER) && !isSealedAt(view.latest().registers, 'bind', t))
    const { withdrawn: _, ...line } = bound.follows ?? {}, follows = params.follows === undefined && params.module === bound.module && bound.follows ? line as Omit<FollowedLine, 'withdrawn'> : params.follows ?? undefined
    if (mayNoOp && bound.programHash === programHash && !('initialState' in initialState) && sameJsonValue(follows ?? null, bound.follows ? line : null) && (params.laws ?? []).every(law => bound.laws?.includes(law) === true)) return { ok: true, submitted: false, programHash }
    const assertion = {
      relation: 'rebind', topics, ...program, ...initialState,
      from: { programHash: bound.programHash, revision: bound.revision },
      ...(follows === undefined ? {} : { follows }),
      ...(params.laws && params.laws.length > 0 ? { laws: [...new Set(params.laws)].sort() } : {}),
    } satisfies AuthorityAssertion
    return { assertion, hashes: bindContent(assertion), programHash }
  }

  /** What stands against binding a batch program as `a` says, in place of `bound` or as the first (`BatchCalls.problem`), or null, as for any other. */
  async #batchProblem(a: BindAssertion, domain: string, bound?: BindRegister): Promise<BatchBindRefused | null> {
    const ref = this.#registryOf(domain)(a.interpreter ?? DEFAULT_INTERPRETER, Number.MAX_SAFE_INTEGER)?.ref
    return ref !== BATCH_INTERPRETER_REF && (bound === undefined || !takesOver(bound)) || this.#modulePrograms === null ? null : (await this.#batchCalls()).problem(a, domain, bound)
  }

  /** The bindings in force of `domain` whose program couldn't take over from the one before, which runs on (`runs`). Bind another that can. `reason` is `unknown` on a device that started from a state after that. */
  refusedPrograms(name = ROOT_TOPIC): readonly { readonly binding: BindRegister; readonly runs: string; readonly reason: string }[] {
    const domain = this.domainOf(name)
    const engine = this.#engines.get(domain)
    return [...this.#bindingsAt(Number.MAX_SAFE_INTEGER).values()].flatMap(binding => {
      const at = binding.domain === domain ? engine?.followed.get(binding.topics[0]!) : undefined, runs = binding.topics.map(t => engine?.getBinding(t)).find(hash => hash !== undefined)
      return at?.revision === binding.revision && at.refused !== null && runs !== undefined ? [{ binding, runs, reason: at.refused }] : []
    })
  }

  /** Relay a signed signal frame on the signal stream (the frame authenticates it: no request signature). */
  async relaySignalFrame(frame: Uint8Array, to: string | null = null, withKey = false): Promise<{ readonly ring: string; readonly seq: number }> {
    this.#assertOpen()
    if (!this.host) throw new Error('SESSION_NO_HOST')
    if (this.host.relaySignalFrame === undefined) throw new Error('SIGNALS_UNAVAILABLE: this connection carries no signals')
    return this.#withHostClock(() => this.host!.relaySignalFrame!(this.logId, frame, to, withKey ? wholeKeys([this.identity.id], this.keyOf) : []))
  }

  /** Whether the service connection carries signals (a stream to hear and send them on; see `LogServiceApi.watchSignals`). */
  get canWatchSignals(): boolean {
    return typeof this.host?.watchSignals === 'function' && typeof this.host.relaySignalFrame === 'function'
  }

  watchSignals(
    params: { readonly ring?: string | null; readonly after?: number },
    onSignals: (batch: { readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }) => void,
    signal: AbortSignal,
  ): Promise<void> {
    if (this.#closing !== null) return Promise.reject(sessionClosed())
    if (this.host?.watchSignals === undefined) return Promise.reject(new Error('SIGNAL_WATCH_UNAVAILABLE'))
    return this.#withHostClock(() => this.host!.watchSignals!(this.#request('signal_poll', this.logId, { ring: params.ring ?? null, after: params.after ?? 0 }), onSignals, signal))
  }

  /** Fetch and open this device's lockbox for the current epoch it lacks of each key group it may read; returns how many opened. */
  async fetchGroupKeys(): Promise<number> {
    const at = this.#authorityView?.latest()
    if (at === undefined || !this.host) return 0
    let opened = 0
    const rules = authorityGenesisOf(this.#genesis)
    for (const [group, g] of at.registers.groups) {
      if (this.getGroupKey(group, g.currentEpoch)?.epoch === g.currentEpoch || !groupAdmits(rules, at.registers, group, this.identity.publicKeyHex, Math.max(this.nowMs(), at.timeMs + 1))) continue
      if ((await this.#obtainGroupKey(group, g.currentEpoch)) !== null) opened += 1
    }
    return opened
  }

  /**
   * Take the group keys sealed to another principal whose private keys this device holds (a
   * passkey keyring): open each of that principal's lockboxes, keep only keys the log names for
   * their epoch, and store copies sealed to this device. Of its own (the default): every key it
   * has a box for. Returns how many epoch keys it gained.
   */
  async adoptGroupKeys(from: LogPrincipalIdentity = this.identity): Promise<number> {
    const at = this.#authorityView?.latest()
    if (at === undefined || !this.host) return 0
    let gained = 0
    const mine: GroupLockbox[] = []
    // Every lockbox of `from` in one request, rather than one per group epoch
    const held = new Map((await this.listLockboxes(from.id, from)).map(lb => [`${lb.group}@${lb.epoch}`, lb]))
    for (const lb of held.values()) if (isSeatGroup(lb.group)) await this.seatSecrets.open(lb, from).catch(() => undefined)
    for (const [group, g] of at.registers.groups) {
      for (const epoch of g.epochs.keys()) {
        if (this.getGroupKey(group, epoch) !== null) continue
        const lb = held.get(`${group}@${epoch}`)
        if (lb === undefined || lb.recipientHex !== from.id) continue
        let epochKey: Uint8Array
        try {
          epochKey = (await openGroupLockbox({ logId: this.logId, lockbox: lb, identity: from })).epochKey
        } catch {
          continue
        }
        this.setGroupKey(group, epochKey)
        gained += 1
        if (from.publicKeyHex === this.identity.publicKeyHex) continue
        mine.push(await sealGroupLockbox({
          logId: this.logId, group, epochKey,
          recipientHex: this.identity.publicKeyHex, recipientWrapPublicKey: this.identity.wrapPublicKey,
        }))
      }
    }
    // Copies for this device, so it reopens them from the host like any member (best effort: the keys are held).
    // Persist in background so callers can immediately decrypt and render without waiting a serial storeLockboxes RTT;
    // `close()` drains pending background stores cleanly.
    if (mine.length > 0) this.#storeLockboxesInBackground(mine)
    return gained
  }

  readonly #pendingLockboxStores = new Set<Promise<void>>()

  #storeLockboxesInBackground(boxes: readonly GroupLockbox[]): void {
    const p = this.storeLockboxes(boxes).then(() => undefined, () => undefined)
    this.#pendingLockboxStores.add(p)
    void p.finally(() => { this.#pendingLockboxStores.delete(p) })
  }

  async #approvedChange(approver: Approver, assertions: readonly AuthorityAssertion[]): Promise<AuthoredEntry> {
    const { creator } = this.#genesis, { createApprovedAuthorityEntry, withDevice } = await import(/*! @chronolog-lazy */ './session-approvals.js')
    return createApprovedAuthorityEntry({ logId: this.logId, creator, approver: withDevice(approver, this.authority?.latest().registers, this.identity), now: () => this.#authorNow(AUTHORITY_DOMAIN), assertions })
  }

  /** Throws where `assertions` name content by its own hash that this device knows as private alone. Anybody may read them. */
  #refusePrivateNames(assertions: readonly AuthorityAssertion[]): Promise<void> | undefined {
    const names = contentResourceHashes([assertions])
    // Nobody waits where nothing is named
    return names.length === 0 ? undefined : this.#refusePrivateIn(names)
  }

  async #refusePrivateIn(names: readonly string[]): Promise<void> {
    const hash = await (await contentProbe()).privateBelow(this.#claimed, names, true)
    if (hash !== undefined) {
      throw Object.assign(new Error(`CONTENT_PRIVATE:${hash}: this device knows it as private content alone, and anybody may read the authority. \`bindTopic\` binds a program of a private domain by the name of its sealed copy`), { code: 'CONTENT_PRIVATE' })
    }
  }

  /** Settle authority assertions signed by another principal: one whose keys this device holds (a keyring publishing its wrap key), or an approver. */
  async submitAuthorityAs(author: LogPrincipalIdentity | Approver, assertions: readonly AuthorityAssertion[]): Promise<AuthorityFactResult> {
    this.#assertOpen()
    const names = this.#refusePrivateNames(assertions)
    if (names !== undefined) await names
    return orProposed(await this.#change('ask' in author ? await this.#approvedChange(author, assertions) : createAuthorityEntry({ logId: this.logId, author, authorTimeMs: this.#authorNow(AUTHORITY_DOMAIN), assertions })), assertions)
  }

  /**
   * Show another log, a page or a Space by name that this device's person has the right of the audience
   * `use.question` here (`checkNamedRight`): for the root that a signed point names, `placeMs` is the
   * point's authority time (default: the state this device has now). Null where they have it through no
   * cohort of their own: what anybody at all may do needs no proof.
   */
  showRight(use: Use, placeMs?: number): { readonly root: Uint8Array; readonly right: NamedRight } | null {
    this.#assertOpen()
    const view = this.#authorityView
    if (view === null) return null
    const registers = placeMs === undefined ? view.latest().registers : view.registersAt(placeMs)
    const me = deviceSubjectOf(this.identity.publicKeyHex), tree = this.#authorityRoots.treeOf(registers)
    const right = tree.show(use.question, personOf(registers, me), me, placeMs ?? this.#hostNow())
    return right === null ? null : { root: Uint8Array.from(tree.root), right: signRight(this.logId, use, right, this.identity) }
  }

  /** Store lockboxes of started epochs on the host (members sealing keys for other members). */
  async storeLockboxes(lockboxes: readonly GroupLockbox[]): Promise<void> {
    this.#assertOpen()
    if (!this.host) throw new Error('SESSION_NO_HOST')
    // In requests of at most LOG_BATCH_BYTES: a rotation at 1,000 members seals megabytes of them
    for (const chunk of lockboxChunks(lockboxes, LOG_BATCH_BYTES)) await this.#storeLockboxChunk(chunk)
  }

  async #storeLockboxChunk(lockboxes: readonly GroupLockbox[]): Promise<void> {
    const res = await this.#withHostClock(() => this.host!.storeLockboxes(this.logId, this.#request('store_lockboxes', this.logId, { lockboxes })))
    if (!res.ok) throw new Error(`LOCKBOXES_REJECTED:${res.reason}`)
  }

  /**
   * Whether this device can give its service back a log it lost: it holds the authority from the genesis, by which it may (`mayRestore`),
   * and of each other domain everything, or everything since the signed state it started from. Nothing proves that it is complete.
   */
  get canRestoreHost(): boolean {
    return this.#unrestorable() === null && this.#mayRestore()
  }

  /** Whether the log's whole history lies in this device's store, as far as it knows of any. */
  get holdsHistory(): boolean { return this.#unrestorable() === null && [...this.#domainSpecs.keys()].every(domain => this.#since(domain) === -1) }

  #mayRestore(): boolean {
    const view = this.#authorityView
    return view !== null && mayRestore(authorityGenesisOf(this.#genesis), view.latest().registers, this.identity.id, this.#hostNow())
  }

  /** From when on this device has all of `domain` (`CopiesCompared.since`): later than this, or from the beginning (-1). Null where its history has a gap. */
  #since(domain: string): number | null {
    return this.#at.prunedBehind.has(domain) ? null : domain === AUTHORITY_DOMAIN && this.#rightsWhole ? -1 : this.#publishedBase(domain)?.throughMs ?? -1
  }

  /** A host has `domain` only from `since` on. Whether this device has all that counts before; if not, it starts again from a checkpoint (`prunedBehind`). */
  #reaches(domain: string, since: number): boolean {
    if (since <= Math.max(this.#checkpointBases.get(domain)?.throughMs ?? -1, this.#decide(domain)?.finalThroughMs ?? -1)) return true
    this.#at.prunedBehind.add(domain)
    return false
  }

  #unrestorable(): string | null {
    if (this.#store === null) return 'no device store keeps the history'
    for (const domain of this.#allDomains()) {
      if (this.#at.prunedBehind.has(domain)) return `${domain}: behind what its host keeps`
      if (domain === AUTHORITY_DOMAIN && !this.#rightsWhole) return `${domain}: its history isn't here`
      if (this.#entries.unread(domain) !== undefined) return `${domain}: waiting for a key`
    }
    return null
  }

  /** Export the locally held signed entries and notary receipts, by time range or entry id. Sealed entries named by id disclose their plaintext. */
  exportHistory(request: LogHistoryRequest): Promise<LogHistoryExport> {
    return this.#whileOpen(async () => (await recovery()).exportHistory(this.#recoveryAccess, request))
  }

  /** Restore the locally held verified entries onto a service with the genesis notary key. Checkpoints, other recipients’ lockboxes and exported views are not reconstructed. */
  restoreHost(): Promise<{ readonly restored: boolean; readonly entries: number; readonly lockboxes: number }> {
    return this.#whileOpen(async () => (await recovery()).restoreHost(this.#recoveryAccess))
  }

  #added: AddedToRestored | null = null

  /** The service got this log back from a device and signs nothing in it, so nothing new becomes final: the name of its store (`StoredLogMeta.store`), or null. */
  get hostRestored(): string | null { return this.#outside === null ? this.#at.restored : this.#outside.restored ?? null }

  /** Whether this device still has to compare what it holds with the restored log its service has (`addToRestored`). */
  get owesRestored(): boolean { return this.#at.owed !== null || this.#owesCopy }
  get #owesCopy(): boolean { return this.hostRestored !== null && this.#store !== null && this.#added?.store !== this.hostRestored }

  /** Of the entries held here, how many the service lost with its log and isn't known to have again. */
  get onlyHere(): number { return this.#added?.onlyHere ?? 0 }

  /** Whether the service stored entries since this device last counted what it lacks: those may be among them, new to this device or not. */
  get onlyHereMoved(): boolean { return this.onlyHere > 0 && this.#countedAt !== this.#cursorsNow() }

  #countedAt = ''
  #cursorsNow(): string { return JSON.stringify([...this.#at.cursors]) }

  /**
   * Give a log that its service got back from another copy (`hostRestored`) what this device has beyond it. One that
   * governs the log gives all it holds, whoever wrote it, also where that copy doesn't know this device yet; any other
   * member its own entries. `onlyHere` says what the service lacks still.
   */
  addToRestored(): Promise<void> {
    return this.#whileOpen(async () => {
      const store = this.hostRestored
      if (store === null && this.#at.owed === null) return
      if (this.#at.met && this.#at.owed === null) { this.#noteAdded({ store: store!, onlyHere: 0 }); return }
      if (!await (await recovery()).addToRestored(this.#recoveryAccess)) return
      this.#at.owed = null
      this.#noteAdded({ store: store ?? '', onlyHere: this.onlyHere })
    })
  }

  #noteAdded(added: AddedToRestored): void {
    this.#added = added
    this.#countedAt = this.#cursorsNow()
    this.#store?.putAddedToRestored(added)
  }

  /**
   * Settle authority assertions signed by this session's identity, then fold them in. `epochKeys`
   * are the keys of the epochs its `group_epoch` assertions start: each is held from the fold that
   * first shows its epoch (no reader sees this device's own epoch without its key), and never when the entry is refused.
   */
  async submitAuthority(assertions: readonly AuthorityAssertion[], options?: SubmitAuthorityOptions): Promise<AuthorityFactResult | BatchBindRefused> {
    this.#assertOpen()
    const names = this.#refusePrivateNames(assertions)
    if (names !== undefined) await names
    // A batch program is tried before it is bound, whatever else the fact says (`bindTopic`)
    for (const a of assertions) {
      // The rules don't see what a command made in a branch, so whoever begins a domain looks there first (docs/TOPIC_TREE.md)
      if (a.relation === 'settings' && this.#authorityView?.latest().registers.settings.has(a.topic) !== true) {
        const taken = [...this.getEngine(a.topic).topics].filter(t => `${t}/`.startsWith(`${a.topic}/`)).sort()
        if (taken.length > 0) return { ok: false, code: 'DOMAIN_NAME_TAKEN', reason: `${a.topic} can't begin a domain: there is ${taken.slice(0, 5).join(', ')}${taken.length > 5 ? ', …' : ''}` }
      }
      if (a.relation !== 'bind' && a.relation !== 'rebind') continue
      const bound = this.#authorityView?.latest().registers.bindingsOf(a.topics)[0]
      if (a.relation === 'rebind' && bound === undefined) continue
      const problem = await this.#batchProblem(a, this.domainOf(a.topics[0]!), a.relation === 'bind' ? undefined : bound)
      if (problem !== null) return problem
    }
    return this.#submitAuthority(assertions, options)
  }

  async #submitAuthority(asked: readonly AuthorityAssertion[], options?: SubmitAuthorityOptions): Promise<AuthorityFactResult> {
    // Both can't be in the authority: an invitation is given once, say
    const old = options?.insteadOf === undefined ? undefined : this.#entries.row(AUTHORITY_DOMAIN, options.insteadOf)
    if (this.#isOnlyHere(old)) this.#authorityView!.forget(old!.id)
    // Who had left a group is what this device knows now, without what it says again
    const groups = this.#authorityView?.latest().registers.groups, assertions = asked.map((a): AuthorityAssertion => {
      const left = a.relation === 'group_epoch' ? groups?.get(a.group)?.left ?? '' : ''
      return left === '' ? a : { ...a, left } as AuthorityAssertion
    })
    if (options?.authorTimeMs !== undefined) this.#assertAfterGenesis(options.authorTimeMs)
    const starting = (options?.epochKeys ?? []).map(k => {
      const epoch = epochKeyCommitment(k.key)
      if (!assertions.some(a => a.relation === 'group_epoch' && a.group === k.group && a.epoch === epoch)) throw new Error(`SESSION_EPOCH_KEY_UNASSERTED:${k.group}`)
      return { epoch, start: { group: k.group, key: Uint8Array.from(k.key), ...(k.pseudonymSeed !== undefined ? { pseudonymSeed: Uint8Array.from(k.pseudonymSeed) } : {}) } }
    })
    const made = options?.approved !== undefined ? await this.#approvedChange(options.approved, assertions)
      : createAuthorityEntry({ logId: this.logId, author: this.identity, authorTimeMs: options?.authorTimeMs ?? this.#authorNow(AUTHORITY_DOMAIN), assertions, ...(options?.shown === undefined ? {} : { shown: options.shown }), ...(options?.along === undefined ? {} : { along: options.along }) })
    // Waiting from before the entry can fold
    for (const s of starting) this.#startingKeys.set(s.epoch, s.start)
    const res = await this.#change(made, options)
    for (const s of starting) this.#startingKeys.delete(s.epoch)
    // Another log that goes by this one hears of it once it is final (`signRights`)
    if (res.ok && (this.#authorityView?.latest().registers.askedMs ?? 0) > 0) this.askClosing(AUTHORITY_DOMAIN, res.factId)
    return orProposed(res, asked)
  }

  /** Keys of epochs this device is starting (`submitAuthority`'s `epochKeys`) not folded yet, by epoch. */
  readonly #startingKeys = new Map<string, StartingEpochKey>()

  /**
   * Hold the key of each epoch this device is starting that the authority now shows. The key of an epoch that left the fold (its entry came
   * too late) stays: it opens what was sealed under it, and nothing is sealed under it any more (`getGroupKey`). Runs in the
   * same synchronous step as each change of the authority's fold (on open too: a restore folds the
   * stored authority after loading the stored keys), so no reader ever sees this device's own epoch
   * without its key.
   */
  #settleStartedKeys(): void {
    const groups = this.#authorityView?.latest().registers.groups
    if (groups === undefined) return
    for (const [epoch, s] of this.#startingKeys) {
      if (groups.get(s.group)?.epochs.has(epoch) !== true) continue
      this.#startingKeys.delete(epoch)
      this.setGroupKey(s.group, s.key, s.pseudonymSeed)
    }
  }

  /**
   * A change of the authority, by this device or another key it holds: an entry like any other. It is checked here by the
   * rules of the log, kept, and in this device's state from then on. A service that can be reached is asked at once, and the links
   * get it when that has answered, so that one it refuses leaves no trace. Where none answers, the links have it at once and
   * the service gets it later (`#sendChanges`). `ownChanges` says how it stands until it is in force for everybody.
   */
  async #change(made: AuthoredEntry, { lockboxes = [], authorTimeMs, insteadOf }: SubmitAuthorityOptions = {}): Promise<AuthorityFactResult> {
    checkEntrySize(made.entry)
    if (this.#modulePrograms !== null) await assertNamedStored(this.#modulePrograms.options.cas, made.said)
    if (this.#outside !== null) return this.#changeFromOutside(made, lockboxes)
    return this.#trackAuthorityWrite((async () => {
      const { said } = made, { id } = said, asks = this.#asksHost, { row } = entryRow(this.logId, this.#specOf(AUTHORITY_DOMAIN)!, made.entry)
      const old = insteadOf === undefined ? undefined : this.#entries.row(AUTHORITY_DOMAIN, insteadOf), before = old && { row: old, entry: this.#entries.entry(AUTHORITY_DOMAIN, old.copy)! }
      // What it shows of another log is checked with the keys of those who signed there
      for (const [, key] of made.keys) this.keys.pass(key)
      let refused = await this.#rulesRefuse(said)
      // It may rest on what somebody else has said meanwhile
      if (refused !== null && asks && await this.#refreshAuthority().catch(() => false)) refused = await this.#rulesRefuse(said)
      if (refused !== null) return refused
      const kept: KeptEntry = { ...row, unsent: true, mine: { ...lockboxes.length > 0 ? { boxes: lockboxes } : {}, ...authorTimeMs !== undefined ? { dated: true as const } : {} } }
      if (before !== undefined && this.#store !== null && !await this.#store.noteMade(before, made => made.mine === undefined ? null : doneWith(made), { row: kept, entry: said })) {
        // A sibling tab has said it again
        this.#entries.forget(AUTHORITY_DOMAIN, [id])
        await syncFromStore(this.#persistenceAccess)
        return { ok: true, entry: receiptOf(row), factId: id, sent: false }
      }
      if (asks) this.#asking.add(id)
      // Whom it lets in has signed nothing here yet, so nobody has a key of theirs to give
      for (const says of said.says) { const a = assertionOf(says); if (a?.relation === 'admit') this.#keysAskedThere.add(principalOf(a.principalHex)) }
      try {
        // Once it is kept it is made. A program that isn't here and can't be fetched now keeps its domain waiting, not this change
        const fold = async (work: Promise<unknown>): Promise<void> => { try { await work } catch (err) { if (this.closed || this.#entries.row(AUTHORITY_DOMAIN, id) === undefined) throw err } }
        await fold(this.#takeEntries(AUTHORITY_DOMAIN, [{ entry: made.entry, unsent: true, mine: kept.mine! }], 'author', { keys: made.keys }))
        if (before !== undefined) this.#replaced(before.row, id)
        await fold(this.#refold([AUTHORITY_DOMAIN]))
        if (!asks) return { ok: true, entry: receiptOf(row), factId: id, sent: false }
        // An answer that takes long is waited for, but the links get it meanwhile
        const letOut = setTimeout(() => this.#letOut(id), LINKS_WAIT_MS)
        let answer: SubmitEntryResult | null
        try { answer = await this.#handInChange(this.#entries.row(AUTHORITY_DOMAIN, id)!) } catch (err) {
          if (this.closed) throw err
          if (namesNothing(err) && before === undefined && this.#isOnlyHere(this.#entries.row(AUTHORITY_DOMAIN, id))) { await this.#takeBack(id); throw err }
          answer = null
          this.#at.answers = false
        } finally { clearTimeout(letOut) }
        if (answer?.ok === false && this.#isOnlyHere(this.#entries.row(AUTHORITY_DOMAIN, id))) {
          if (before === undefined) { await this.#takeBack(id); return answer as AuthorityRefusal }
          // Nobody is there to hear of it now, as somebody was who changed something: the person finds it by `ownChanges`
          const why = await this.#rulesRefuse(said)
          if (why !== null) await this.refuseChange(id, why)
        }
        return { ok: true, entry: receiptOf(row), factId: id, sent: answer?.ok === true, ...(answer?.ok === true && answer.deduplicated === true ? { deduplicated: true } : {}) }
      } finally { this.#letOut(id) }
    })())
  }

  /**
   * What a device says that doesn't read the log, as itself or by a key it holds (a keyring that lets it in): it has too little of the
   * authority to judge it, so nothing is kept here and a service that has the log answers.
   */
  async #changeFromOutside(made: AuthoredEntry, lockboxes: readonly GroupLockbox[]): Promise<AuthorityFactResult> {
    if (this.host === null || !this.#online) throw new Error('SESSION_NO_HOST')
    const [answer] = await this.#submitEntries(AUTHORITY_DOMAIN, [{ entry: made.entry, keys: made.keys, ...(lockboxes.length > 0 ? { lockboxes } : {}) }])
    if (answer === undefined) return { ok: false, code: 'ENTRY_INVALID', reason: 'the service gave no answer for it' }
    if (!answer.ok) return answer as AuthorityRefusal
    await this.#refreshAuthority()
    return { ok: true, entry: answer.entry, factId: made.said.id, sent: true }
  }

  /** Whether a service is asked about a change made here before anybody hears of it. Where none has the log yet (`begins`), nobody can object. */
  get #asksHost(): boolean { return this.host !== null && this.#online && this.#begins === null }

  /** Changes made here that the service is being asked about for the first time: nobody else hears of them until it answers. */
  readonly #asking = new Set<string>()
  #letOut(id: string): void {
    if (this.#asking.delete(id) && this.#entries.row(AUTHORITY_DOMAIN, id) !== undefined) this.#emitPeerFacts({ domain: AUTHORITY_DOMAIN, copies: [id], source: 'author' })
  }

  /** Whether nobody but this device has a change made here. */
  #isOnlyHere(row: KeptEntry | undefined): boolean { return row?.mine !== undefined && row.unsent === true && row.mine.given !== true && row.mine.sending !== true }

  /** Why the rules of the log don't take a change where its date puts it, by the authority held here; null: they do, or that can't be told here. */
  async #rulesRefuse(said: LogEntry): Promise<AuthorityRefusal | null> {
    const genesis = this.#genesis, view = this.#ensureAuthorityView(), at = said.head.at!, t = view.positionOf(said)
    if (at > this.#hostNow() + this.#maxFutureSkew(AUTHORITY_DOMAIN)) {
      const retryAtMs = at - this.#maxFutureSkew(AUTHORITY_DOMAIN)
      return { ok: false, code: 'FACT_FROM_FUTURE', retryAtMs, reason: `FACT_FROM_FUTURE: retry at ${retryAtMs}` }
    }
    if (at < genesis.createdAtMs) return { ok: false, code: 'BEFORE_GENESIS', reason: `BEFORE_GENESIS: authored at ${at}, before the log was created at ${genesis.createdAtMs}` }
    if (t - 1 < view.startsAtMs) return null
    const before = view.atTime(t - 1)
    await this.#readyFor([said], before.registers)
    const applied = applyAuthorityEntry(authorityGenesisOf(genesis), before.registers, said, t, this.#shownCheck ?? undefined)
    if (applied.ok) return null
    const { code, reason, rules, together } = applied
    return { ok: false, code, reason, ...(rules === undefined ? {} : { rules }), ...(together === undefined ? {} : { together }) }
  }

  /** The changes on their way to the service, whoever sends them. A service that is slow to answer is asked once. */
  readonly #underway = new Map<string, Promise<SubmitEntryResult>>()

  /** Give the service a change made here: the content it names, then the entry with its lockboxes. What the log has past this device's comes back with the answer. */
  #handInChange(row: KeptEntry): Promise<SubmitEntryResult> {
    const work = this.#giveChange(row).finally(() => { this.#underway.delete(row.id) })
    this.#underway.set(row.id, work)
    return work
  }
  async #giveChange(row: KeptEntry): Promise<SubmitEntryResult> {
    const content = contentOf(row), given: GivenEntry = { entry: row.entry!, keys: signerKeys([row.entry!], this.keyOf) }
    if (content.length > 0) await this.#contentAhead(content)
    await this.#hearFirst()
    // A request stays within LOG_BATCH_BYTES: the entry takes the lockboxes that fit, the rest follow it
    const [first = [], ...rest] = lockboxChunks(row.mine?.boxes ?? [], LOG_BATCH_BYTES - row.entry!.length), after = this.#authorityCursor()
    const unsend = await this.#noteSending([row])
    if (unsend === null) return { ok: false, code: 'ENTRY_INVALID', reason: 'it was taken back' }
    const [answer] = await this.#submitEntries(AUTHORITY_DOMAIN, [{ ...given, ...(first.length > 0 ? { lockboxes: first } : {}) }], { after })
    if (answer?.ok === false) unsend()
    if (answer === undefined || !answer.ok) return answer ?? { ok: false, code: 'ENTRY_INVALID', reason: 'the service gave no answer for it' }
    if (answer.deduplicated === true) await this.#takeBack(row.id)
    else this.#noteGiven(row)
    // Whoever the change puts out (a keyring that put another in its own place) is taken, and reads and stores no more: what didn't fit follows from
    // whoever else holds it
    try {
      for (const chunk of rest) await this.#storeLockboxChunk(chunk)
      if (rest.length === 0) await this.#pullAfterAuthorityWrite(after, answer)
      else await this.#pullAuthority()
    } catch (err) { if (!/REQUEST_UNAUTHORIZED:read$/u.test(errorMessage(err))) throw err }
    this.#settleChanges()
    this.#tellSent(row.id, true)
    return answer
  }

  /** Where the service did not answer last, a request that says nothing about what waits goes first: while it fails, all of that can be taken back. */
  async #hearFirst(): Promise<void> {
    if (this.#at.answers) return
    await this.#refreshAuthority()
    this.#at.answers = true
  }

  /**
   * Changes made here are about to be given to the service: note that durably first, so that none of them is taken back where the answer is lost.
   * Answers what to call where the service refuses them, or null where one of them was taken back or said again meanwhile, and then none goes.
   */
  async #noteSending(rows: readonly KeptEntry[]): Promise<(() => void) | null> {
    // A mark from an earlier request, whose answer was lost, is not this one's to take off
    const marked: string[] = [], mark = (kept: KeptEntry): KeptEntry | null => kept.mine === undefined ? null : { ...kept, mine: { ...kept.mine, sending: true } }
    const unsend = (): void => {
      for (const copy of marked) this.#entries.note(AUTHORITY_DOMAIN, copy, ({ mine, ...kept }) => { const { sending: _, ...left } = mine ?? {}; return { ...kept, ...(mine === undefined ? {} : { mine: left }) } })
    }
    for (const { copy } of rows) {
      const row = this.#entries.row(AUTHORITY_DOMAIN, copy), entry = this.#entries.entry(AUTHORITY_DOMAIN, copy)
      if (row?.mine === undefined || row.mine.sending === true || entry === undefined) continue
      if (this.#store !== null && !await this.#store.noteMade({ row, entry }, mark)) break
      this.#entries.note(AUTHORITY_DOMAIN, copy, kept => mark(kept) ?? kept)
      marked.push(copy)
    }
    if (rows.every(({ copy }) => this.#entries.row(AUTHORITY_DOMAIN, copy)?.mine?.sending === true)) return unsend
    unsend()
    return null
  }

  /** What a change names goes to a service before it. Where none answers it goes later, with the change; what this device lacks itself is its caller's mistake. */
  async #contentAhead(hashes: readonly string[]): Promise<void> {
    if (!this.#asksHost) return
    try { await this.publishContent(hashes) } catch (err) { if (this.closed || /^(?:CONTENT|SESSION)_/u.test(errorMessage(err))) throw err }
  }

  #changesToSend(): KeptEntry[] {
    return this.#entries.mine(AUTHORITY_DOMAIN).filter(row => row.unsent === true && row.mine!.refused === undefined && !this.#asking.has(row.id))
  }

  /** What says a late change again, with new keys (`LogApplicationSession`). Without it a late one goes out as it is. */
  renewChanges: (() => Promise<void>) | null = null

  /**
   * Hand in the changes made here that no service has, the oldest first and before any write, which may rest on them. One that may
   * be too late by now is judged by what the votes say since, and said again rather than sent. Returns those the service refused.
   */
  async #sendChanges(): Promise<{ factId: string; code: string; reason?: string }[]> {
    const rejected: { factId: string; code: string; reason?: string }[] = []
    if (this.host === null || !this.#online || this.#changesToSend().length === 0) return rejected
    if (this.#changesToSend().some(row => this.#isPast(row))) {
      if (!await this.#refreshAuthority()) return rejected
      await this.renewChanges?.()
    }
    for (const row of this.#changesToSend()) {
      if (this.renewChanges !== null && this.#isLate(row)) continue
      // Who made it hears the answer. Without one it is sent again here
      const underway = this.#underway.get(row.id)
      if (underway !== undefined && await underway.then(() => true, () => false)) continue
      let answer: SubmitEntryResult
      try { answer = await this.#handInChange(row) } catch (err) {
        // A refusal of what this change names says nothing about the others: it waits, and they and the pull go on
        const reason = errorMessage(err), [code] = reason.split(':', 1) as [string]
        if (!isRefusal(err) || !code.startsWith('CONTENT_')) throw err
        if (namesNothing(err)) await this.refuseChange(row.id, { code, reason })
        rejected.push({ factId: row.id, code, reason })
        continue
      }
      const said = this.#entries.entry(AUTHORITY_DOMAIN, row.copy)
      // Taken back meanwhile: there is nothing to hear of it
      if (answer.ok || said === undefined) continue
      const refused = await this.#rulesRefuse(said)
      // What only holds at this service may pass, and says nothing about the change
      if (refused !== null) await this.refuseChange(row.id, refused)
      rejected.push({ factId: row.id, code: answer.code, ...('reason' in answer ? { reason: answer.reason } : {}) })
    }
    return rejected
  }

  /**
   * Give the service all that waits here in one request, with the content that it names: the changes of the authority, the oldest first, then the
   * writes, which may rest on them. It takes all of that or nothing. Returns how many entries it took. 0: they can't go so, or the service doesn't
   * take them so, and each goes by itself (`publishPending`), where it hears what is wrong with it.
   *
   * A device that made several changes without a connection then waits for one answer instead of one for each, and a sync does this by itself. A log
   * that was begun here (`begins`) is opened with all of it, so that nobody can have closed the time of its first writes. `content`: more that goes along.
   */
  async publishTogether({ content = [] }: { readonly content?: readonly string[] } = {}): Promise<number> {
    this.#assertOpen()
    const all = this.#together, before = all.gone
    const unique = [...new Set(content)]
    for (const root of unique) {
      this.#togetherAlongCounts.set(root, (this.#togetherAlongCounts.get(root) ?? 0) + 1)
      all.along.add(root)
    }
    try { await this.#requested(async () => { await this.#sealing; await this.#sendTogether() }) } finally {
      for (const root of unique) {
        const left = (this.#togetherAlongCounts.get(root) ?? 1) - 1
        if (left <= 0) { this.#togetherAlongCounts.delete(root); all.along.delete(root) }
        else this.#togetherAlongCounts.set(root, left)
      }
    }
    all.writes = 0
    // A sync that was first took it along
    return all.gone - before
  }

  readonly #together: JointRequests = { last: null, gone: 0, writes: 0, along: new Set() }
  readonly #togetherAlongCounts = new Map<string, number>()

  /** Send what waits together, or open the log begun here with it. */
  #sendTogether(): Promise<unknown> {
    return this.#together.last = Promise.allSettled([this.#together.last]).then(() => this.#giveTogether())
  }

  async #giveTogether(): Promise<unknown> {
    const { host } = this, begins = this.#begins
    // One change by itself says more where it is refused, and writes alone go in a request for each domain already
    if (host === null || !this.#online || (begins === null && (this.pendingCount < 2 || this.#changesToSend().length === 0))) return null
    if (begins === null) await this.#hearFirst()
    return (await import('./log-session-together.js').catch(() => null))?.giveTogether({
      session: this, host, begins, genesis: this.#genesis, authoring: this.#authoringAccess, sentAt: this.#at, requests: this.#together,
      changes: () => this.#changesToSend(),
      goesAlone: row => this.#underway.has(row.id) || (begins === null && this.#isPast(row)),
      heldBack: domain => this.#heldBackWrites(domain),
      waits: (domain, item, now) => (begins === null && this.#agedAt(item, now)) || this.#trialsHere?.withVoters(domain, item.factId) === true,
      inline: (cas, roots) => this.#inlineContent(cas, roots, [], LOG_BATCH_BYTES),
      handOut: (domain, ids) => this.#handOut(domain, ids),
      sending: rows => this.#noteSending(rows),
      withoutKnown: entry => this.#withoutKnown(entry),
      ask: call => this.#withHostClock(call),
      begun: () => { this.#begun() },
      there: ({ domain, ...given }, { copy }) => { this.#handIn(domain, copy, given.entry); this.#noteThere(given); this.#askNowThere(domain, copy) },
      given: rows => {
        for (const row of rows) this.#noteGiven(row)
        this.#settleChanges()
        for (const row of rows) this.#tellSent(row.id, true)
      },
      take: async (domain, items) => {
        await this.#takeEntries(domain, items.map(item => item.row), 'service', { keys: [] })
        this.#publishResults(domain, items.map(item => item.entry))
      },
    })
  }

  /** The service has a change made here, with its lockboxes. */
  #noteGiven(row: KeptEntry): void {
    this.#entries.note(AUTHORITY_DOMAIN, row.copy, ({ unsent: _, mine, ...kept }) => {
      const { boxes: __, ...left } = mine ?? {}
      return { ...kept, ...(mine === undefined ? {} : { mine: { ...left, given: true } }) }
    })
  }

  /** Whether the time a change was made at may be closed for those who sign the authority. */
  #isPast(row: KeptEntry): boolean {
    return this.#aged(AUTHORITY_DOMAIN, row.at, this.#now())
  }

  /** Whether a change made here came too late: they closed its time without it. */
  #isLate(row: KeptEntry): boolean {
    if (row.mine === undefined || row.mine.refused !== undefined) return false
    return this.#decisions.get(AUTHORITY_DOMAIN)?.decisions.get(row.id) === 'refused'
  }

  /** The changes made here that aren't in force for everybody yet, or never will be, the oldest first. */
  ownChanges(): readonly OwnChange[] {
    return this.#entries.mine(AUTHORITY_DOMAIN).flatMap(row => {
      const entry = this.#entries.entry(AUTHORITY_DOMAIN, row.copy), refusal = row.mine!.refused
      if (entry === undefined || (refusal === undefined && this.factStatus(AUTHORITY_DOMAIN, row.id) === 'final')) return []
      const state = refusal !== undefined ? 'refused' : this.#isLate(row) ? 'late' : row.unsent === true ? 'here' : 'sent'
      return [{ id: row.id, atMs: row.at, says: entry.says.flatMap(s => assertionOf(s) ?? []), state, ...(refusal !== undefined ? { refusal } : {}) } satisfies OwnChange]
    })
  }

  /** The changes made here that came too late, each with what is to be said again (`submitAuthority`'s `insteadOf`): what the log would still go by today, had it had it in time. */
  lateChanges(): readonly LateChange[] {
    const view = this.#authorityView
    return view === null ? [] : this.#entries.mine(AUTHORITY_DOMAIN).filter(row => this.#isLate(row)).flatMap(row => {
      const entry = this.#entries.entry(AUTHORITY_DOMAIN, row.copy)
      if (entry === undefined) return []
      const late = { code: 'late', reason: 'it came after those who sign had closed its time' }
      if (entry.by !== this.identity.id || row.mine!.dated === true) return [{ id: row.id, says: [], groups: [], moot: late }]
      const isKey = (a: AuthorityAssertion): boolean => a.relation === 'group_epoch' || a.relation === 'group_pseudonyms'
      const all = entry.says.flatMap(s => assertionOf(s) ?? []), says = view.stillSaid(entry).flatMap(s => assertionOf(s) ?? []).filter(a => !isKey(a))
      // Keys alone are started again by whoever finds that they are due
      const gone = entry.says.filter(s => { const a = assertionOf(s); return a !== null && a !== undefined && !isKey(a) })
      const superseded = says.length === 0 && gone.some(one => view.wouldChange({ ...entry, says: [one] }, this.#hostNow()))
      // Where somebody else has started one since, it is not this one's turn any more
      const newest = view.latest().registers.groups, groups = [...new Set(all.flatMap(a => a.relation === 'group_epoch' && (says.length > 0 || (newest.get(a.group)?.startedMs ?? 0) <= row.at) ? [a.group] : []))]
      return [{ id: row.id, says, groups, ...(entry.shown.length > 0 ? { shown: { rows: entry.shown, keys: signerKeys([row.entry!], this.keyOf) } } : {}), ...(superseded ? { moot: { code: 'superseded', reason: 'it came late, and somebody has said something else since' } } : {}) }]
    })
  }

  /** A change made here has no effect and isn't said again. Its person hears why (`ownChanges`), if there is a reason to. */
  async refuseChange(id: string, refusal?: { readonly code: string; readonly reason?: string }): Promise<void> {
    const row = this.#entries.row(AUTHORITY_DOMAIN, id)
    if (row?.mine === undefined) return
    if (refusal === undefined) { if (this.#isOnlyHere(row)) await this.#takeBack(id); else this.#entries.note(AUTHORITY_DOMAIN, row.copy, doneWith) } else {
      const onlyHere = this.#isOnlyHere(row), { code, reason } = refusal
      this.#entries.note(AUTHORITY_DOMAIN, row.copy, ({ unsent: _, ...kept }) => ({ ...kept, mine: { ...(onlyHere ? {} : { given: true as const }), refused: { code, ...(reason !== undefined ? { reason } : {}) } } }))
      if (onlyHere) { this.#authorityView!.forget(id); await this.#refold([AUTHORITY_DOMAIN]) }
    }
    this.#tellSent(id, false)
    this.#notifyChange([AUTHORITY_DOMAIN])
  }

  /** The person has seen that a change of theirs was refused (`ownChanges`). */
  async dismissChange(id: string): Promise<void> {
    this.#assertOpen()
    const row = this.#entries.row(AUTHORITY_DOMAIN, id)
    if (row?.mine?.refused === undefined) return
    if (row.mine.given === true) this.#entries.note(AUTHORITY_DOMAIN, row.copy, doneWith)
    else this.#entries.forget(AUTHORITY_DOMAIN, [row.copy])
    this.#notifyChange([AUTHORITY_DOMAIN])
  }

  /** Take back a change made here that nobody else has. False: somebody may have it. */
  async takeBackChange(id: string): Promise<boolean> {
    const now = this.#saidAgainAs(id)
    if (this.#asking.has(now) || !this.#isOnlyHere(this.#entries.row(AUTHORITY_DOMAIN, now))) return false
    await this.#takeBack(now)
    this.#tellSent(now, false)
    return true
  }

  async #takeBack(id: string): Promise<void> {
    this.#entries.forget(AUTHORITY_DOMAIN, [id])
    this.#authorityView?.forget(id)
    this.#settleStartedKeys()
    await this.#refold([AUTHORITY_DOMAIN])
  }

  /** What was said again, by the id it had. */
  readonly #saidAgain = new Map<string, string>()
  #saidAgainAs(id: string): string { let now = id; for (let next; (next = this.#saidAgain.get(now)) !== undefined;) now = next; return now }

  #replaced(old: KeptEntry, by: string): void {
    this.#saidAgain.set(old.id, by)
    if (this.#isOnlyHere(old)) this.#entries.forget(AUTHORITY_DOMAIN, [old.copy])
    else this.#entries.note(AUTHORITY_DOMAIN, old.copy, doneWith)
  }

  readonly #sentWaiters = new Set<(id: string, sent: boolean) => void>()
  #tellSent(id: string, sent: boolean): void { for (const waiter of [...this.#sentWaiters]) waiter(id, sent) }

  /** Resolves once a service has a change made here, whenever that is, also said again. False: it never will. */
  changeSent(id: string, signal?: AbortSignal): Promise<boolean> {
    const row = this.#entries.row(AUTHORITY_DOMAIN, this.#saidAgainAs(id))
    if (row === undefined || row.mine?.refused !== undefined) return Promise.resolve(false)
    if (row.unsent !== true) return Promise.resolve(true)
    return new Promise((resolve, reject) => {
      const done = (): void => { this.#sentWaiters.delete(heard); signal?.removeEventListener('abort', stop) }
      const heard = (which: string, sent: boolean): void => { if (which === this.#saidAgainAs(id)) { done(); resolve(sent) } }
      const stop = (): void => { done(); reject(signal!.reason as Error) }
      if (signal?.aborted === true) { reject(signal.reason as Error); return }
      this.#sentWaiters.add(heard)
      signal?.addEventListener('abort', stop)
    })
  }

  /** Let go of the changes made here that are in force for everybody and that a service has. One that others kept from having any effect is named to its person. */
  #settleChanges(): void {
    const view = this.#authorityView
    if (view === null) return
    for (const row of this.#entries.mine(AUTHORITY_DOMAIN)) {
      if (row.mine!.refused !== undefined || row.unsent === true) continue
      const behind = view.behindBase(row)
      if (!behind && this.#finalityBindings(AUTHORITY_DOMAIN).length > 0 && this.factStatus(AUTHORITY_DOMAIN, row.id) !== 'final') continue
      const said = this.#entries.entry(AUTHORITY_DOMAIN, row.copy), without = said === undefined || behind ? null : view.whyWithout(said)
      this.#entries.note(AUTHORITY_DOMAIN, row.copy, without === null ? doneWith : kept => ({ ...kept, mine: { given: true, refused: without } }))
    }
  }

  /**
   * The key of `group`'s epoch `epoch`: the one held, else this device's lockbox from the host,
   * opened and checked against the log. `null` when there is none this device can open (a missing
   * or stale lockbox is not an error: a member that holds the key seals a new one).
   */
  async #obtainGroupKey(group: string, epoch: string): Promise<Uint8Array | null> {
    const held = this.getGroupKey(group, epoch)
    if (held !== null) return held.key
    if (!this.host) return null
    const lb = await this.#ownLockbox(group, epoch)
    if (lb === null) return null
    // A rotation notice or a stale-epoch write can arrive before this replica has pulled
    // the entry that starts the epoch.
    if (!this.#authorityView?.latest().registers.groups.get(group)?.epochs.has(epoch)) {
      await this.#pullAuthority()
    }
    try {
      return await this.#openLockbox(lb, group, epoch)
    } catch (err) {
      this.#lockboxFailures.set(`${group}@${epoch}`, errorMessage(err))
      return null
    }
  }

  /** Lockboxes this device found but could not open, by `group@epoch`, with why. */
  get lockboxFailures(): ReadonlyMap<string, string> {
    return this.#lockboxFailures
  }

  readonly #lockboxFailures = new Map<string, string>()

  /**
   * Open a lockbox for `group`'s epoch `epoch` and keep what it holds only if the log has that epoch: the key
   * must be the one it is named by (`openGroupLockbox`), and a pseudonym must be on the epoch's list.
   */
  async #openLockbox(lb: GroupLockbox, group: string, epoch: string): Promise<Uint8Array> {
    if (lb.group !== group || lb.epoch !== epoch) throw new Error(`LOCKBOX_MISMATCH:${group}@${epoch}`)
    if (isSeatGroup(group)) return this.seatSecrets.open(lb)
    const { epochKey, pseudonymSeed } = await openGroupLockbox({ logId: this.logId, lockbox: lb, identity: this.identity })
    const g = this.#authorityView?.latest().registers.groups.get(group)
    if (g?.epochs.has(epoch) !== true) throw new Error(`GROUP_EPOCH_NOT_ON_LOG:${group}@${epoch}`)
    if (pseudonymSeed !== undefined && g.pseudonyms.get(epoch)?.has(createPseudonym(pseudonymSeed).hash) !== true) throw new Error(`GROUP_PSEUDONYM_NOT_ON_LOG:${group}@${epoch}`)
    this.setGroupKey(group, epochKey, pseudonymSeed)
    return epochKey
  }

  /** Hold a key of `group`, whose epoch is named by it, with this member's pseudonym seed if it has one. */
  setGroupKey(group: string, key: Uint8Array, pseudonymSeed?: Uint8Array): void {
    const epoch = epochKeyCommitment(key)
    if (pseudonymSeed !== undefined) this.#pseudonymSeeds.set(`${group}@${epoch}`, Uint8Array.from(pseudonymSeed))
    let byEpoch = this.#groupKeys.get(group)
    if (!byEpoch) {
      byEpoch = new Map()
      this.#groupKeys.set(group, byEpoch)
    }
    if (!byEpoch.has(epoch)) this.#keyHeldSince.set(`${group}@${epoch}`, this.#now())
    byEpoch.set(epoch, Uint8Array.from(key))
    this.#store?.putGroupKey(group, epoch, key, this.#pseudonymSeeds.get(`${group}@${epoch}`))
    for (const domain of this.#appStates.keys()) this.#askAppState(domain)
    void this.#lookAgain().catch(() => undefined)
    // A fold that stopped at a state sealed under it goes on
    const stopped = [...this.#interrupted].flatMap(([domain, { reason }]) => (reason === 'key-missing' && domainLabel(this.#domainSpecs.get(domain)) === group ? [domain] : []))
    if (stopped.length > 0) void this.#whileOpen(() => this.#whileRunning(() => this.#refold(stopped))).catch(() => undefined)
    this.#sealWaiting(group)
  }

  /** Waiting writes that are being sealed for a new key: none of them is sent meanwhile. */
  #sealing: Promise<void> = Promise.resolve()

  /**
   * A key of `group` came. Own writes that wait are sealed for it and go to the links, where nobody takes the copy there is any more: a service takes none under
   * an epoch before the last rotation, a link one of an earlier date still. If somebody has the copy before, the entry counts once all the same.
   */
  #sealWaiting(group: string): void {
    if (!this.#pendingOutbox.some(({ row }) => row.label === group)) return
    this.#sealing = Promise.allSettled([this.#sealing, this.#publishing, this.#together.last]).then(() => this.#whileOpen(async () => {
      const waiting = this.#pendingOutbox.filter(item => item.row.label === group && !this.#storing.has(item.factId) && (this.host !== null || !this.#takenAsSealed(item.row))), before = new Map(waiting.map(item => [item, item.row.copy]))
      await (await authoring()).sealForNow(this.#authoringAccess, waiting)
      const fresh = new Map<string, string[]>()
      for (const item of waiting) if (item.row.copy !== before.get(item) && !this.#heldBack.get(item.domain)?.has(item.factId)) fresh.set(item.domain, [...fresh.get(item.domain) ?? [], item.factId])
      for (const [domain, ids] of fresh) this.#emitPeerFacts({ domain, copies: this.#copiesOf(domain, ids), source: 'author' })
    })).catch(() => undefined)
  }

  /** Whether links take this copy of a private write as it is sealed. */
  #takenAsSealed({ entry, label, at }: KeptEntry): boolean {
    const sent = entry === undefined ? null : decodeAnyEntry(entry)
    return sent !== null && 'sealing' in sent && this.#sealsAt(label, bytesToHex(sent.sealing.epoch), at)
  }

  readonly #interrupted = new Map<string, FoldInterruption>()
  /** The steps each stopped fold waits for: that of the entry it stopped at, and of those behind it that rest on nothing unfinished. */
  readonly #pendingSteps = new Map<string, readonly PendingStep[]>()

  /**
   * Domains whose fold stopped before an entry on a fault of this device rather than of the log
   * (`FoldInterruptedError`): a content node the entry's program reads that could not be fetched
   * (`reason: 'missing-content'`, `missing` names it), or a host fault (a crashed sandbox, a failed
   * fetch), or a derivation nobody has claimed yet that this replica leaves unexecuted
   * (`reason: 'derivation-pending'`, `derivation` names it), or a
   * private group epoch key this device does not hold yet (`reason: 'key-missing'`, `key` names it
   * when known: show it as waiting for access, not as an error). The
   * entry has no outcome here and nothing after it is folded; the domain shows what came before it.
   * It goes on by itself once the content, the key or the claim is there or the fault is over, also without a sync (`FoldRetries`).
   * Never a refusal of the entry: a device that lacks something never decides an entry differently
   * from one that does not.
   */
  get interruptedFolds(): ReadonlyMap<string, FoldInterruption> {
    return this.#interrupted
  }

  /** Note what the fold of `domain` stopped at, or that it did not. Whether that is another thing than before. */
  #setInterruption(domain: string, err: FoldInterruptedError | null): boolean {
    const steps = err === null ? [] : stepsOf(err)
    if (steps.length > 0) this.#pendingSteps.set(domain, steps)
    else this.#pendingSteps.delete(domain)
    this.#retries.ended(domain, err)
    if (err === null) {
      const went = this.#interrupted.delete(domain)
      if (went) this.#tellInterrupted()
      return went
    }
    const before = this.#interrupted.get(domain), now: FoldInterruption = {
      reason: err.reason,
      missing: err.missing,
      ...(err.factId !== undefined ? { factId: err.factId } : {}),
      ...(err.derivation !== undefined ? { derivation: err.derivation } : {}),
      ...(err.key !== undefined ? { key: err.key } : {}),
      ...(this.#retries.rests(err.factId) ? { resting: true as const } : {}),
      message: err.reason === 'missing-content' && err.detail?.startsWith('BIND_CONTENT_MISSING:')
        ? err.detail + ' ' + err.message : err.message,
    }
    this.#interrupted.set(domain, now)
    const moved = JSON.stringify(now) !== JSON.stringify(before)
    if (moved) this.#tellInterrupted()
    return moved
  }

  readonly #interruptionListeners = new Set<() => void>()

  /** `interruptedFolds` says another thing than before. */
  onInterrupted(listener: () => void): () => void {
    this.#interruptionListeners.add(listener)
    return () => { this.#interruptionListeners.delete(listener) }
  }

  /** After the step that noted it, so a listener finds the fold and what it stopped at together. */
  #tellInterrupted(): void {
    queueMicrotask(() => {
      for (const listener of [...this.#interruptionListeners]) {
        try { listener() } catch { /* A listener's failure is its own */ }
      }
    })
  }

  /** When the folds that stopped are tried again (`FoldRetries`). */
  readonly #retries: FoldRetries = new FoldRetries({
    visible: () => this.#visible(),
    whenWritten: (hashes, came) => this.#modulePrograms?.options.cas.whenWritten(hashes, came) ?? (() => undefined),
    goOn: domains => this.#whileOpen(() => this.#whileRunning(() => this.#refold(domains))),
  })
  /** Whether somebody looks at the page (`idlePrefetch.visible`). */
  #visible: () => boolean = pageVisible

  /** The programs an entry at `position` runs, by their hashes, and which of them this device lacks; or that it hasn't read which there are. */
  #programsAt(domain: string, position: number): string {
    if (!this.readRules) return 'unread'
    return [...this.#bindingsAt(position).values()].flatMap(b => (b.domain === domain ? [`${bindingProgramHash(b)}${this.#engines.get(domain)?.hasProgram(bindingProgramHash(b)) === true ? '' : '?'}`] : [])).sort().join()
  }

  /** Fold `domain` on, also where a step rests after it ended in a fault (`FoldInterruption.resting`): for somebody who asks for it. */
  async retryFold(name = ROOT_TOPIC): Promise<void> {
    const domain = this.domainOf(name)
    this.#assertOpen()
    this.#retries.lift(domain)
    const at = this.#interrupted.get(domain)
    if (at?.resting === true) {
      const { resting: _, ...again } = at
      this.#interrupted.set(domain, again)
      this.#tellInterrupted()
    }
    if (this.#interrupted.has(domain)) await this.#whileRunning(() => this.#refold([domain]))
  }

  /** The private domains of this log whose content this device may have. */
  privateDomains(): readonly string[] { return this.#states.privateDomains() }

  /** Fetches a window of nodes without what they link. In a private domain they lie sealed, and those that came before say where. */
  #fetchBeside({ label }: Pick<ReadSource, 'label'>, cas: ContentAddressedStore, host: LogServiceApi, hashes: readonly string[], signal?: AbortSignal): Promise<number> {
    const stop = signal === undefined ? {} : { signal }
    return label === 'public' ? this.#fetchNodesInto(cas, host, publicNames(hashes), null, { links: false, bestEffort: true, ...stop }) : this.#fetchContentInto(cas, hashes, { links: false, ...stop }).then(() => hashes.length)
  }

  // Read only a window around the fault. The enclosing tree can span a
  // whole filesystem. Its cached bytes and unrelated branches do not count
  // towards the window or make a small scan fall back to serial faults.
  // `cousins`: after the missing node's own siblings, those below the nodes beside its parent, for a reader that goes through all of them.
  #readAheadWindow(engine: ReadSource, cas: ContentAddressedStore, missing: string, limit: number, topics: Iterable<string>, cousins = false): readonly string[] {
    const partition = partitionOf(engine)
    const queue = new Set<string>()
    const seen = new Set<string>()
    const above = new Map<string, string>()
    const add = (hash: string, parent?: string) => {
      if (seen.has(hash) || queue.size >= 4096) return
      seen.add(hash)
      const node = cas.getSyncView(hash, partition)
      if (node === null || node.links.length === 0) return
      queue.add(hash)
      if (parent !== undefined) above.set(hash, parent)
    }
    // Lookahead must never fault unrelated fold pages into memory. Seed the
    // faulting topics first so deep process/RAM trees are visited before unrelated VFS trees, then a few others.
    const states = engine.topicStates()
    const names = new Set(topics), most = names.size + READ_AHEAD_TOPICS
    for (const name of states.keys()) { if (names.size >= most) break; names.add(name) }
    const known: unknown[] = []
    for (const name of names) {
      try { known.push(states.get(name)) } catch (error) {
        if (!(error instanceof TopicPageMiss)) throw error
      }
    }
    for (const hash of contentResourceHashes(known)) add(hash)
    for (const hash of queue) {
      const node = cas.getSyncView(hash, partition)
      if (!node) continue
      const start = node.links.indexOf(missing)
      if (start >= 0) {
        const batch = new Set([missing])
        const take = (links: readonly string[], from: number): void => {
          for (let i = 0; i < links.length && batch.size < limit; i++) {
            const child = links[(from + i) % links.length]!
            // Only what somebody said lies sealed, or in the clear: a hash that nobody spoke of stays here
            if (!cas.getSyncView(child, partition) && (partition === 'public' || this.#states.knows(child))) batch.add(child)
          }
        }
        take(node.links, start + 1)
        const parent = above.get(hash)
        const beside = cousins && parent !== undefined ? cas.getSyncView(parent, partition)?.links ?? [] : [], own = beside.indexOf(hash)
        for (let i = 1; i < beside.length && batch.size < limit; i++) take(cas.getSyncView(beside[(own + i) % beside.length]!, partition)?.links ?? [], 0)
        return [...batch]
      }
      for (const child of node.links) add(child, hash)
    }
    return []
  }

  /**
   * `engine.fold`, fetching from the log's content what an entry's program needs as the fold asks for
   * it (an interruption naming `missing` content) while other entries fold on. Rejects with the
   * interruption on a host fault, or when the content cannot be fetched: a hash in `tried` (already
   * fetched for in this pass) is not asked for again. `live`: the domain whose own fold it is.
   */
  #fold(engine: DomainFoldEngine, rows: readonly FoldRow[], tried = new Set<string>(), scratch?: FoldScratch, live?: string): Promise<readonly CommandOutcomeRecord[]> {
    this.#costs.add('foldedFacts', rows.filter(r => r.folded === undefined && r.withdrawn !== true).length)
    if (engine.label === 'public' && scratch === undefined) this.#idleRecent(rows.map(r => r.entry))
    // A scratchpad reads its parent's content, but every fill (read-ahead included) goes into its
    // own disposable overlay; closing it cancels the requests still out.
    const cas = scratch?.cas ?? this.#modulePrograms?.options.cas
    const isPublic = engine.label === 'public', into = { isPublic, ...(scratch ? { signal: scratch.signal } : {}) }
    const fetch = (hashes: readonly string[], adaptive: boolean) => cas ? this.#fetchContentInto(cas, hashes, { ...into, ...(adaptive ? { closure: 'adaptive' as const } : {}) }) : Promise.resolve(0)
    let windows = READ_AHEAD_WINDOWS
    const facts = new Map(rows.map(r => [r.entry.id, r.entry]))
    let aborted: unknown, named = false
    /** Beside the first fetch: what the entries' programs need of the maps of content. */
    const nameable = (to: ContentAddressedStore): void => {
      named = true
      const states = engine.topicStates()
      void import('./content-map.js').then(({ readyToName }) => readyToName(to, states, rows.map(r => r.entry), engine.label === 'public' ? 'public' : 'private', nodes =>
        this.#fetchContentInto(to, nodes, { links: false, ...into }))).catch(() => { /* Whoever needs it asks again */ })
    }
    /** Whether what `err` lacked is here now. */
    const recover = async (err: FoldInterruptedError): Promise<boolean> => {
      if (!named && err.reason === 'missing-content' && cas !== undefined) nameable(cas)
      // An entry of the log names what it names in the clear. A trial's may have it from a private domain
      if (isPublic && this.#entries.known.get(engine.domain)?.has(err.factId ?? '') !== true) await this.#states.refuseForeign([...err.missing, ...err.nodes, ...err.trees])
      if (live !== undefined && err.reason === 'host-fault') this.#retries.failed(live, err, this.#programsAt(live, rows.find(r => r.entry.id === err.factId)!.entry.head.at!))
      const fresh = err.reason === 'missing-content' ? err.missing.filter(h => !tried.has(h)) : []
      // Nodes their reader reads alone (a run's package roots): all of them in one round trip,
      // without what they link, through the requests in flight (an idle prefetch of one is
      // joined, not repeated). Past a failure the missing node is fetched as any other. Tried
      // under their own keys: a later read of such a package whole still fetches its tree.
      const alone = fresh.length > 0 ? err.nodes.filter(h => !tried.has(`alone:${h}`)) : []
      if (alone.length > 0) {
        for (const h of alone) tried.add(`alone:${h}`)
        scratch?.signal.throwIfAborted()
        const loaded = await (scratch
          ? this.#fetchContentInto(scratch.cas, alone, { ...into, links: false })
          : this.fetchContent(alone, undefined, { links: false, isPublic })).then(() => true, () => false)
        if (loaded) return true
      }
      // A node of a tree its reader reads whole: fetch the whole tree in as few answers as its
      // bytes allow, bounded and checked node by node, instead of one restart per node. A
      // scratchpad's tree goes into its own overlay (`cas` is the overlay), stopping at its abort.
      let trees: readonly string[] = fresh.length > 0 ? err.trees.filter(h => !tried.has(h)) : []
      for (const h of trees) tried.add(h)
      if (trees.length > 0 && cas && engine.label !== 'public') {
        // What lies sealed is asked for by where it lies: the service never hears what it is called
        const open = await this.#states.openInto(cas, trees, true).catch(() => null)
        scratch?.signal.throwIfAborted()
        if (open?.length === 0) return true
        // Whatever nobody says is public is left to those that follow, which ask only who may hear of it
        trees = open === null ? [] : await this.#states.askable(open)
      }
      if (trees.length > 0) {
        const host = this.host
        // One tree a run reads whole (a package): pages can show it streaming in
        const shown = trees.length === 1 && this.#contentProgress.active ? new ContentReadProgress(this.#contentProgress, trees) : null
        let loaded = false
        const remainingTrees: string[] = []
        if (cas && host && host.fetchBlob !== undefined && trees.length <= 4) {
          const began = cas.readCacheIdentity, packs = await this.#fetchPacks(cas, host, trees, shown, scratch ? { signal: scratch.signal } : undefined)
          for (const [at, treeRoot] of trees.entries()) {
            if (packs[at]?.complete === true) {
              cas.noteWhole([treeRoot], began)
              continue
            }
            // Streamed partial packs already persisted their verified prefix into `cas`;
            // `fetchBoundedContent` skips cached nodes and finishes only the missing frontier.
            remainingTrees.push(treeRoot)
          }
          loaded = remainingTrees.length === 0
        } else {
          remainingTrees.push(...trees)
        }
        if (!loaded && cas && host && remainingTrees.length > 0) {
          loaded = await import('./content-fetch.js').then(({ fetchBoundedContent }) => fetchBoundedContent(cas, remainingTrees, CONTENT_TREE_FETCH_LIMITS, async hashes => {
            scratch?.signal.throwIfAborted()
            const answer = await this.#askContent(host, publicNames(hashes), { encodings: ['deflate-raw'], closure: true })
            this.#contentHeard(answer)
            scratch?.signal.throwIfAborted()
            return answer
          }, 'tree', {
            closure: true,
            onNode: (h: string, bytes: number, links: readonly string[], fetched: boolean) => {
              if (fetched) this.#at.holds.add(h)
              this.#unnamed.learn(h, links)
              shown?.node(h, bytes, links, fetched)
            },
            ...(shown !== null ? { onAnswer: () => shown.flush() } : {}),
          })).then(() => true, () => false)
        }
        if (!loaded && cas && host && this.#hasContentFallback()) {
          loaded = await this.#fetchNodesInto(cas, host, publicNames(remainingTrees), shown, scratch ? { signal: scratch.signal } : undefined).then(() => true, () => false)
        }
        shown?.flush(true, loaded)
        scratch?.signal.throwIfAborted()
        if (loaded) return true
      }
      if (fresh.length > 0) {
        for (const h of fresh) tried.add(h)
        scratch?.signal.throwIfAborted()
        // A node its reader reads alone is never fetched with what it links, even past a failed
        // fetch of the nodes named with it: it is asked for by itself once more (a package root
        // whose fellow root the host lacks must not bring its whole package).
        const named = new Set(err.nodes)
        if (fresh.every(h => named.has(h))) {
          if (await (scratch
            ? this.#fetchContentInto(scratch.cas, fresh, { ...into, links: false })
            : this.fetchContent(fresh, undefined, { links: false, isPublic })).then(() => true, () => false)) return true
          fresh.length = 0
        }
      }
      if (fresh.length > 0) {
        const faultFact = facts.get(err.factId!)
        const faultTopics = faultFact
          ? [...new Set(commandTopics(faultFact))]
          : []
        if (cas && windows > 0 && fresh.length === 1) {
          // The siblings after the missing node, up to READ_AHEAD_NODES, asked for in parallel
          // requests of READ_AHEAD_REQUEST_NODES each. Each request is charged to the fold's
          // window budget, whether it succeeds or not.
          const batch = this.#readAheadWindow(engine, cas, fresh[0]!, Math.min(READ_AHEAD_NODES, windows * READ_AHEAD_REQUEST_NODES), faultTopics)
          windows -= Math.max(1, Math.ceil(batch.length / READ_AHEAD_REQUEST_NODES))
          const host = this.host
          if (batch.length > 1 && host) {
            // Fetch the missing node plus its sibling read-ahead window via host + peer fallback
            // in parallel requests of READ_AHEAD_REQUEST_NODES each. Best-effort keeps every valid
            // node that arrives even if an unrelated neighbour is absent, so a peer's in-flight R2
            // upload never disables read-ahead (`windows = 0`) for the fold.
            const loads: Promise<number>[] = []
            for (let offset = 0; offset < batch.length; offset += READ_AHEAD_REQUEST_NODES) {
              loads.push(this.#fetchBeside(engine, cas, host, batch.slice(offset, offset + READ_AHEAD_REQUEST_NODES), scratch?.signal).catch(() => 0))
            }
            const counts = await Promise.all(loads)
            if (counts.every(n => n === 0)) windows = 0
            scratch?.signal.throwIfAborted()
            if (await cas.getRaw(fresh[0]!, partitionOf(engine)) !== null) return true
          }
        }
        const topicKeys = faultTopics.length > 0 ? faultTopics : [engine.label]
        const adaptive = topicKeys.some(k => this.#warmFoldTopics.has(k))
        if (await fetch(fresh, adaptive).then(() => true, () => false)) {
          if (scratch === undefined) for (const k of topicKeys) this.#warmFoldTopics.add(k)
          return true
        }
      }
      return false
    }
    // Entries that lack the same content at once wait for one fetch of it, and each runs again once
    const fetched = new Map<string, Promise<boolean>>(), again = new Set<string>()
    return engine.fold(rows, err => {
      const shared = err.missing.map(h => fetched.get(h)).find(p => p !== undefined)
      const key = `${err.factId}:${err.missing.join()}`
      if (shared !== undefined && !again.has(key)) {
        again.add(key)
        return shared
      }
      // A scratchpad closed meanwhile ends the fold with its reason
      const run = recover(err).catch((error: unknown) => { aborted ??= error; return false })
      for (const h of err.missing) fetched.set(h, run)
      return run
    }).catch((err: unknown) => { throw aborted ?? err }).finally(() => { this.#claimsDue() })
  }

  /**
   * Domains that hold an entry whose key this device lacks, with the key it waits for. A member that
   * holds the key seals it to this device; until then the domain shows what this device can read.
   */
  get awaitingKeys(): ReadonlyMap<string, { readonly group: string; readonly epoch: string }> {
    const out = new Map<string, { readonly group: string; readonly epoch: string }>()
    for (const domain of this.#domainSpecs.keys()) {
      const need = this.#entries.awaiting(domain, (group, epoch) => this.#authorityView?.latest().registers.groups.get(group)?.epochs.has(epoch) !== false)
      if (need !== undefined) out.set(domain, need)
    }
    return out
  }

  /** The key of a group's epoch, if this device has it; without `epoch` the newest one it has, by the order of the log. */
  getGroupKey(group: string, epoch?: string): { readonly epoch: string; readonly key: Uint8Array } | null {
    const byEpoch = this.#groupKeys.get(group)
    if (!byEpoch || byEpoch.size === 0) return null
    const held = (epoch: string | undefined) => { const key = epoch === undefined ? undefined : byEpoch.get(epoch); return key === undefined ? null : { epoch: epoch!, key } }
    if (epoch !== undefined) return held(epoch)
    const g = this.#authorityView?.latest().registers.groups.get(group)
    return g === undefined ? held([...byEpoch.keys()].at(-1)) : held(g.currentEpoch) ?? held([...g.epochs.keys()].findLast(e => byEpoch.has(e)))
  }

  /** What was read at another host is compared with this one's first (`meetHost`). One that doesn't know this device yet lets it compare nothing: that is `addToRestored`'s to do. */
  async #meet(): Promise<void> {
    if (!this.#at.unmet) return
    try { this.#at.met = await (await recovery()).meetHost(this.#recoveryAccess) } catch (err) { if (!this.#shutOut(err)) throw err }
    this.#at.unmet = false
  }

  /** Build the `BootRequest` this session would send to its current host (e.g. to piggyback onto `selfAdmit`). */
  async prepareBootRequest(options?: {
    readonly authenticated?: boolean
    readonly checkpoints?: boolean
    readonly pictures?: boolean
  }): Promise<BootRequest | undefined> {
    if (!this.host) return undefined
    const wantAuth = options?.authenticated ?? true
    const cursors: Record<string, string> = {}
    for (const [d, cursor] of this.#at.cursors) cursors[d] = cursor
    const has = wantAuth ? this.#standardHere() : []
    const reader = wantAuth ? this.#readRequest() : undefined
    return {
      logId: this.logId,
      ...(reader !== undefined ? { reader } : {}),
      ...(options?.checkpoints === false ? { checkpoints: false } : {}),
      ...(options?.pictures === true ? { pictures: true } : {}),
      ...(has.length > 0 ? { has } : {}),
      cursors,
    }
  }

  /** 1-RTT Boot against the host service (unauthenticated brand-new device OR returning authenticated principal). */
  bootFromHost(options?: {
    readonly authenticated?: boolean
    /** `false`: replay from the genesis; the boot answer offers no checkpoints. */
    readonly checkpoints?: boolean
    /** Bring the pictures beside the checkpoints along (`BootRequest.pictures`). */
    readonly pictures?: boolean
    /** Optional hook invoked right after `boot()` answers (before `pullAuthority`) to install an authority checkpoint. */
    readonly beforeAuthorityCatchUp?: (response: BootResponse) => Promise<void>
    /**
     * Runs once the boot answer is in and lockboxes are open, before the authority is pulled: the
     * place to start empty domains from the answer's checkpoints (`installCheckpoints`), so
     * neither the authority nor the domains are replayed from the genesis. It may go on installing
     * them after it returns (`installing`): see `catchUpFromBoot`.
     */
    readonly beforeCatchUp?: (response: BootResponse) => Promise<void | { readonly installing: Promise<void> }>
    /** Optional boot response already fetched (e.g. piggybacked on `selfAdmit`). */
    readonly preloadedBoot?: BootResponse
  }): Promise<{
    readonly response: BootResponse
    readonly unwrappedLockboxCount: number
  }> {
    return this.#whileOpen(async () => { await this.#meet(); return bootFromHost(this.#authorityAccess, options) }).then(async booted => {
      await this.#members.loaded()
      this.#outside = null
      return booted
    }, async (err: unknown) => {
      if (this.#shutOut(err)) await this.standing()
      throw err
    })
  }

  /**
   * Take what boot answer `response` carried for `domain` once the domain's checkpoint is in place,
   * for a domain held for its checkpoint during that boot (which skipped it, its `beforeCatchUp`
   * still `installing`): the domain's bindings, the entries past the checkpoint the answer offered
   * (only from that checkpoint's installed state, as at boot), then the pull from where they end. The hold ends in between:
   * a sync that pulls the domain before it is known where the answer ended would read all of it from its first entry.
   */
  catchUpFromBoot(response: BootResponse, domain: string): Promise<void> {
    return this.#whileOpen(async () => {
      if (!this.#domainSpecs.has(domain)) return
      let page: PullAfterResponse | undefined
      try {
        // Its programs, from the checkpoint the boot waited for (`bootFromHost`), or else from the service
        if (this.#bindingsAfterCheckpoint.delete(domain)) { this.#onBindings?.(); await this.#applyNewBindings() }
        page = this.#at.cursors.has(domain) ? undefined : bootFirstPage(response, domain)
        if (!page && response.cursors?.[domain] !== undefined && !this.#at.cursors.has(domain)) {
          await this.#takeBootDelta(domain, response, response.bestCheckpoints[domain] ?? null)
        }
        // It holds all that the answer said of the domain. What the pull finds is news, as for any device
        if (this.#at.cursors.has(domain)) this.#arriving.get(domain)?.end()
      } finally { this.holdForCheckpoint(domain, false) }
      await this.#pullDomain(domain, page)
    })
  }

  /** Join as this device (`LogEntrance.join`): the log decides its role. */
  selfAdmit(how: LogJoin & { readonly lockboxes?: readonly GroupLockbox[] }): Promise<{ readonly unwrappedLockboxCount: number }> {
    return this.#whileOpen(() => selfAdmit(this.#authorityAccess, how))
  }

  #entrance: LogEntrance | null = null

  /** The ways into the log for this device while it does not read it. */
  async entrance(): Promise<LogEntrance> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const { LogEntrance } = await import('./log-entrance.js')
    return this.#entrance ??= new LogEntrance({ host: this.host, logId: this.logId, identity: this.identity, now: () => this.#hostNow() })
  }

  #outside: LogStanding | null = null

  /** What the service last said of this device while it may not read the log (`standing`); null while it reads, and before it was asked. */
  get outside(): LogStanding | null { return this.#outside ?? this.#removedHere() }

  /** What the authority held here says of this device where it no longer reads the log: it may have heard of that over a link. Null: it reads, or never did. */
  #removedHere(): LogStanding | null {
    const view = this.#authorityView
    if (view === null || isOpen(this.#genesis) || this.#authorityAllowsMe('read')) return null
    const { registers } = view.latest()
    if (this.#outBy?.registers !== registers) this.#outBy = { registers, out: view.stoppedReading(this.identity.id) !== null }
    return this.#outBy.out ? standingOf(authorityGenesisOf(this.#genesis), registers, this.identity.id, this.#hostNow()) : null
  }
  #outBy: { readonly registers: AuthorityRegisters; readonly out: boolean } | null = null

  /** The copies of the entries by which `who` stopped reading the log: a link tells it that much, and nothing after. */
  lastReadBy(who: PrincipalId): readonly string[] {
    return this.#copiesOf(AUTHORITY_DOMAIN, (this.#authorityView?.stoppedReading(who)?.by ?? []).map(e => e.id))
  }

  /**
   * Ask what the log holds of this device (`LogService.standing`), as whoever is refused its rights must. Of a device that was
   * removed the service shows the entries that did it: they are folded here, so the device takes nobody's word for it. What it
   * wrote since and had not sent the service refuses then, each by itself, so that its person hears of it.
   */
  async standing(): Promise<LogStanding> {
    const standing = await this.#askStanding()
    if (standing.removed && !standing.reads && this.pendingCount > 0) await this.publishPending()
    return standing
  }

  async #askStanding(): Promise<LogStanding> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    for (let sinceMs = -1; ;) {
      const since = Math.max(0, ...[...this.#authorityView?.entries().values() ?? []].map(e => e.head.at!))
      const { removal, keys, nowMs: _nowMs, ...standing } = await this.#withHostClock(() => this.host!.standing(this.logId, this.#request('standing', this.logId, { sinceMs: since })))
      if (removal.length > 0 && this.#authorityView !== null && since !== sinceMs) {
        await this.#takeEntries(AUTHORITY_DOMAIN, removal, 'service', { keys })
        sinceMs = since
        continue
      }
      this.takeStanding(standing)
      return standing
    }
  }

  /** What a way into the log heard of this device (`LogEntrance`); null: it is in. */
  takeStanding(standing: LogStanding | null): void { this.#outside = standing === null || standing.reads ? null : standing }

  /** The newest authority the service shows this device: all of it, or, where it is shut out, what the log holds of it. Whether it reads. */
  async #refreshAuthority(told = false): Promise<boolean> {
    try {
      await this.#pullAuthority(undefined, told)
      this.#outside = null
    } catch (err) {
      if (!this.#shutOut(err)) throw err
      await this.#askStanding()
    }
    return this.#outside === null
  }

  /** Whether `err` is the refusal of a private log to one who does not read it. */
  #shutOut(err: unknown): boolean {
    return isReadRefused(err) || errorMessage(err).startsWith('LOG_PRIVATE')
  }

  /** For a copy of this log: the family root, when this log is itself a copy (else the copy's parent is the root). */
  async #familyRootIfCopy(): Promise<{ readonly familyRootLogId?: string }> {
    const root = familyRootOf(this.#genesis)
    return root === this.logId ? {} : { familyRootLogId: root }
  }

  /** The fork family this log belongs to (`familyRootOf` its genesis). */
  async familyRootLogId(): Promise<string> {
    return familyRootOf(this.#genesis)
  }

  /** The first entries of a log made here that no host has yet (`LogSessionOptions.begins`). */
  #begins: readonly GivenEntry[] | null = null

  /** Open the log at the host in use, which said that it doesn't have it. False where that isn't this device's to do: another one had it, and may have lost or deleted it. */
  async #beginAtHost(): Promise<boolean> {
    const begins = this.#begins
    if (begins === null) return false
    await this.#sendTogether()
    if (this.#begins === null) return true
    try { await this.host!.openLog({ genesis: this.#genesis, entries: begins.map(given => ({ domain: AUTHORITY_DOMAIN, ...given })) }) } catch (err) {
      // Another tab was first
      if (!errorMessage(err).startsWith('LOG_EXISTS')) throw err
    }
    return true
  }

  /** A host has the log. */
  #begun(): void {
    if (this.#begins === null) return
    this.#begins = null
    this.#store?.dropBegins()
  }

  #hostNow(): number {
    return this.#now() + this.#at.skewMs
  }

  /** This device's clock (what it authors with and dates expiries by; no service clock is trusted). */
  nowMs(): number {
    return this.#now()
  }

  /** The author time for a new entry of `domain`: this device's clock, kept above all that voters have closed and its last write. */
  nextAuthorTime(name = ROOT_TOPIC): number {
    const domain = this.domainOf(name)
    return this.#authorNow(domain)
  }

  /**
   * Run a call that signs requests in the service's time. A device whose clock is off signs
   * requests the service finds stale: then take the service's time once and run it again (it signs
   * anew, with a fresh nonce). Every signed request to this session's service goes through here.
   */
  async #withHostClock<T>(call: () => Promise<T>): Promise<T> {
    try {
      const answer = await call()
      this.heardFrom()
      return answer
    } catch (err) {
      const at = err instanceof Error ? /\b(?:SIGNAL_)?REQUEST_STALE:(\d+)/u.exec(err.message)?.[1] : undefined
      if (at === undefined) throw err
      // The refusal tells the service's time: signed anew by that, once
      this.#at.skewMs = Number(at) - this.#now()
      this.#at.reading = null
      return call()
    }
  }

  /**
   * `recipientHex`'s lockbox for a group epoch, asked as `signer` (this device by default): the
   * request is signed, so logs that hide metadata answer it for the recipient or a key courier. A person's
   * secret is named by its group alone, without an epoch.
   */
  fetchLockbox(group: string, epoch: string | null, recipientHex: string, signer: LogPrincipalIdentity = this.identity): Promise<GroupLockbox | null> {
    if (!this.host) return Promise.resolve(null)
    return this.#withHostClock(() => this.host!.fetchLockbox(this.logId, signHostRequest({
      action: 'fetch_lockbox', to: this.host!.address, logId: this.logId, body: { group, epoch, recipientHex }, issuedAtMs: this.#hostNow(), signer,
    })))
  }

  /**
   * The exact set of `group@epoch` lockboxes the service returned on the latest `boot` (`null` when
   * unknown / invalidated by `boxesCame()` or a fresh non-boot sync). Any lockbox absent from this set
   * is known not to exist on the service yet — including groups whose authority entries folded after boot.
   */
  #knownBoxes: Set<string> | null = null

  /** `boxes` are all the service has for this device. Until a sync without that answer, or word of new ones, nobody asks for the others. */
  #boxesListed(boxes: readonly GroupLockbox[]): void {
    this.#knownBoxes = new Set(boxes.map(({ group, epoch }) => `${group}@${isSeatGroup(group) ? '' : epoch}`))
  }

  /** The service has new boxes: ask it again. */
  boxesCame(): void {
    this.#knownBoxes = null
    this.seatSecrets.boxesCame()
  }

  #ownLockbox(group: string, epoch: string | null): Promise<GroupLockbox | null> {
    if (this.#knownBoxes !== null && !this.#knownBoxes.has(`${group}@${epoch ?? ''}`)) return Promise.resolve(null)
    return this.fetchLockbox(group, epoch, this.identity.id)
  }

  /** Every lockbox sealed to `recipientHex`, asked as `signer` (this device by default). */
  listLockboxes(recipientHex: string, signer: LogPrincipalIdentity = this.identity): Promise<readonly GroupLockbox[]> {
    if (!this.host) return Promise.resolve([])
    return this.#withHostClock(() => this.host!.listLockboxes(this.logId, signHostRequest({
      action: 'list_lockboxes', to: this.host!.address, logId: this.logId, body: { recipientHex }, issuedAtMs: this.#hostNow(), signer,
    })))
  }

  /**
   * Of `wanted` (group epochs and their recipients), the `group@epoch:recipientHex`
   * that already hold a lockbox, asked in as few requests as `MAX_LOCKBOX_PRESENCE` allows.
   */
  async lockboxPresence(wanted: readonly { readonly group: string; readonly epoch: string; readonly recipientHex: PrincipalId }[]): Promise<Set<string>> {
    const held = new Set<string>()
    if (!this.host) return held
    for (let i = 0; i < wanted.length; i += MAX_LOCKBOX_PRESENCE) {
      const epochs = new Map<string, { readonly group: string; readonly epoch: string; readonly recipients: PrincipalId[] }>()
      for (const w of wanted.slice(i, i + MAX_LOCKBOX_PRESENCE)) {
        const id = `${w.group}@${w.epoch}`
        let e = epochs.get(id)
        if (e === undefined) epochs.set(id, (e = { group: w.group, epoch: w.epoch, recipients: [] }))
        e.recipients.push(w.recipientHex)
      }
      const asked = [...epochs.values()]
      const present = await this.#withHostClock(() => this.host!.lockboxPresence(this.logId, signHostRequest({
        action: 'lockbox_presence', to: this.host!.address, logId: this.logId, body: { epochs: asked }, issuedAtMs: this.#hostNow(), signer: this.identity,
      })))
      // Only of those asked about, whatever the answer names
      for (const [j, e] of asked.entries()) for (const id of e.recipients) if (present[j]?.includes(id) === true) held.add(`${e.group}@${e.epoch}:${id}`)
    }
    return held
  }

  /** Who else may have a key: each open link. An answer comes back through `takeKeys`. */
  readonly #keyHolders = new Set<(ids: readonly PrincipalId[]) => void>()
  readonly #keysWanted = new Set<PrincipalId>()
  readonly #keysAskedThere = new Set<PrincipalId>()
  readonly #keysCame = new Set<() => void>()

  /** `ask` is asked for keys that are missing here, until the returned function is called. */
  askForKeys(ask: (ids: readonly PrincipalId[]) => void): () => void {
    this.#keyHolders.add(ask)
    return () => { this.#keyHolders.delete(ask) }
  }

  /** Call `listener` whenever keys came that were asked for. */
  onKeys(listener: () => void): () => void {
    this.#keysCame.add(listener)
    return () => { this.#keysCame.delete(listener) }
  }

  /** Get the keys of `ids`, from the service and over the links at once: whoever has one is enough. `heard`: something just came by the service, so it is asked whatever else of it fails. */
  async wantKeys(ids: readonly string[], heard = false): Promise<void> {
    const wanted = this.keys.lacks(ids).filter(id => !this.#keysWanted.has(id))
    // Who asks for one member's key has just read something by them. The other readers may know that, but not the service of a log
    // that hides its authors: there it is asked for all members' keys, whatever this device came across (`#askForMissingKeys`)
    const members = this.#hidesAuthors() ? this.#authorityView!.latest().registers.devices : null
    this.#expectKeys(this.#keysWanted, wanted)
    for (let from = 0; from < wanted.length; from += MAX_KEYS_ASKED) for (const ask of this.#keyHolders) ask(wanted.slice(from, from + MAX_KEYS_ASKED))
    await this.#askServiceForKeys(wanted.filter(id => members?.has(id) !== true), heard)
  }

  /** Whether an epoch of this log has hidden authors. */
  #hidesAuthors(): boolean {
    return [...this.#authorityView?.latest().registers.groups.values() ?? []].some(({ pseudonyms }) => pseudonyms.size > 0)
  }

  /** For a while an answer with these is taken, and nobody is asked for them twice. */
  #expectKeys(where: Set<PrincipalId>, ids: readonly PrincipalId[]): void {
    for (const id of ids) where.add(id)
    if (ids.length > 0) (setTimeout(() => { for (const id of ids) where.delete(id) }, KEYS_WAIT_MS) as { unref?: () => void }).unref?.()
  }

  async #askServiceForKeys(ids: readonly PrincipalId[], heard = false): Promise<void> {
    if (!this.host || !(this.#online || heard)) return
    this.#expectKeys(this.#keysWanted, ids)
    try {
      for (let from = 0; from < ids.length; from += MAX_KEYS_ASKED) {
        const answer = await this.#withHostClock(() => this.host!.keys(this.logId, ids.slice(from, from + MAX_KEYS_ASKED), this.#reader(AUTHORITY_DOMAIN)))
        for (const key of answer) { const id = idOfKey(key); if (id !== null) this.#at.keys.add(id) }
        await this.#takeKeys(answer)
      }
      for (const id of ids) this.#keysAskedThere.add(id)
    } catch { /* A link may still bring them, and the next that needs one asks again */ }
  }

  /** Keys somebody sent: those that were asked for are kept. */
  takeKeys(answer: readonly WholeKey[]): void { void this.#takeKeys(answer).catch(() => undefined) }

  async #takeKeys(answer: readonly WholeKey[]): Promise<void> {
    // What nobody here is named by nor signed anything that is kept, such as a guest who only sends live signals, isn't stored
    const registers = this.#authorityView?.latest().registers
    if (this.keys.takeAnswer(this.#keysWanted, answer, id => registers?.devices.has(id) === true || registers?.revoked.has(id) === true).length === 0) return
    for (const listener of [...this.#keysCame]) listener()
    await this.#lookAgain()
  }

  /** Learn the service's clock (after a request was refused as stale). */
  async #syncClock(): Promise<void> {
    if (!this.host) return
    const sentAt = this.#now()
    const info = await this.host.info()
    this.#at.skewMs = info.nowMs - Math.round((sentAt + this.#now()) / 2)
  }

  /** Who asks for `domain`, where not anybody may read it (`isOpen`). */
  reader(domain: string): LogReader { return this.#reader(domain) }

  #reader(domain: string): LogReader {
    return (domain === AUTHORITY_DOMAIN ? isOpen(this.#genesis) : domainLabel(this.#specOf(domain)) === 'public') ? {} : { reader: this.#readRequest() }
  }

  /** What this device reads the log with, signed anew a little before the service would refuse it. */
  #readRequest(): SignedHostRequest<null> {
    const age = this.#hostNow() - (this.#at.reading?.issuedAtMs ?? 0)
    if (this.#at.reading === null || this.#at.reading.to !== this.host?.address || age < 0 || age >= REQUEST_FRESHNESS_MS * 0.9) this.#at.reading = this.#request('read', this.logId, null)
    return this.#at.reading
  }

  #request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B> {
    return signHostRequest({ action, to: this.host!.address, logId, body, issuedAtMs: this.#hostNow(), signer: this.identity })
  }

  /**
   * Whether this device may show `who` the log's rights: they are open to anybody, or `who` reads the log. A device that holds none beyond the genesis has
   * none to show, and doesn't know its readers yet: whoever offers it the log would else wait for its answer for good.
   */
  showsRightsTo(who: string): boolean {
    const view = this.#authorityView
    return isOpen(this.#genesis) || view === null || (!this.#checkpointBases.has(AUTHORITY_DOMAIN) && view.entries().size === 0) || view.can(who, 'read', this.logId, Number.MAX_SAFE_INTEGER)
  }

  /** Whether the log's latest authority lets this device `action` on the log. */
  #authorityAllowsMe(action: string): boolean {
    return this.#authorityView?.can(this.identity.publicKeyHex, action, this.logId, Number.MAX_SAFE_INTEGER) ?? false
  }

  /**
   * Whether it lets this device write anything in `domain`, or anywhere: somebody may hold `write` for one topic alone. One that has
   * not joined writes what a grant to `@anyone` opens as a guest (`guestStanding`).
   */
  #mayWriteIn(domain?: string): boolean {
    const view = this.#authorityView
    return view !== null && isJoined(view.latest().registers, this.identity.id) && view.writes(this.identity.id, domain)
  }

  #guestCredential: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null = null

  /** What a guest's entry says of its sign-in and its name, attached when this device writes as a guest (`opensWrites`). */
  #guestCredentialNotes(spec: DomainRecord): readonly EntryStatement[] {
    const asGuest = domainLabel(spec) === 'public' && this.#authorityView !== null && !this.#mayWriteIn(spec.domain) &&
      opensWrites(this.#authorityView.latest().registers)
    return asGuest && this.#guestCredential !== null ? [
      credentialNote(this.#guestCredential.accountId, this.#guestCredential.attestation),
      // The name it writes under, unless it stays anonymous
      ...(this.#guestCredential.displayName !== undefined ? [guestNameNote(this.#guestCredential.displayName)] : []),
    ] : []
  }

  /**
   * Write as a guest under this sign-in (a `write` grant to `@signed-in`): entries this device writes
   * while it holds no write carry the credential (`credentialNote`), and the name the guest writes
   * under when it keeps one (`guestNameNote`). `null` writes as anyone.
   */
  setGuestCredential(credential: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null): void {
    this.#guestCredential = credential
    // What waited for it goes now
    if (this.#ownUndecided.size > 0) this.#scheduleRequeue()
  }

  /**
   * Take back a write of this device that nobody was given yet: it was never written. False: it isn't here, or somebody may have it already, and
   * only the log can withdraw it.
   */
  async takeBack(factId: string): Promise<boolean> {
    const domain = this.#unsent.get(factId)
    if (domain === undefined) return false
    return this.#withDomainLock(domain, async () => {
      const from = this.#entries.known.get(domain)?.get(factId)
      if (from === undefined || !this.#unsent.has(factId)) return false
      const move: OwnMove = { domain, from, row: this.#rowOf(domain, factId), onlyUnsent: true, origin: null, serving: [], to: [], code: 'withdrawn', reason: 'its author took it back' }
      if (this.#store !== null && await this.#store.moveAuthored([move]) === null) return false
      this.#noteMoved(domain, from, move.code, move.reason)
      this.#forgetOwn(domain, factId)
      await this.#rebuildDomainEngineNow(domain)
      this.#notifyChange([domain])
      return true
    })
  }

  /** How many entries this device can still write as a guest in `domain`, as it holds the domain, and when the next window begins; null where it is none. */
  guestAllowance(name = ROOT_TOPIC): { readonly left: number; readonly again: number } | null {
    const domain = this.domainOf(name)
    const allowance = this.#allowance(domain, this.#guestCredential === null ? null : { accountId: this.#guestCredential.accountId, ...this.#guestCredential.attestation })
    return allowance === 'none' ? null : allowance
  }

  /** The same under `credential`; null for whoever isn't counted, 'none' for whoever may write nothing (as far as this device knows). */
  #allowance(domain: string, credential: ReturnType<typeof credentialOf>): { readonly left: number; readonly again: number } | 'none' | null {
    const view = this.#authorityView, engine = this.#engines.get(domain), at = this.#nextTime(domain), key = this.identity.id
    if (view === null || engine === undefined) return 'none'
    const { registers } = view.latest(), genesis = authorityGenesisOf(this.#genesis)
    if (isJoined(registers, key)) return null
    const guest = guestContentStanding(genesis, registers, key, credential, at)
    if (guest === undefined) return 'none'
    if (pageOpensTo(genesis, registers, key, guest.account, at)) return null
    return engine.ahead.guestLeft(at, { key, account: guest.account }, guestLimitsOf(registers, domain))
  }

  readonly #signedInGuests = new Map<string, SignedInGuest>()
  #signedInGuestsVersion = 0

  /** A guest entry folded here with standing under an account: its author signed in, for its credential's window. */
  #noteSignedInGuest(entry: LogEntry): void {
    const signedIn = signedInGuestOf(entry)
    if (signedIn === null) return
    const author = entry.by
    const held = this.#signedInGuests.get(author)
    const next = laterSignedInGuest(held, signedIn)
    if (next === held) return
    this.#signedInGuests.set(author, next)
    this.#signedInGuestsVersion++
  }

  /**
   * The latest sign-in the guest entries of `authorHex` this device folded carried, checked by the
   * fold (`guestStanding`), or undefined: what lets a signed-in guest use signals
   * (`signedInGuestMaySignal`).
   */
  signedInGuest(authorHex: string): SignedInGuest | undefined {
    return this.#signedInGuests.get(principalOf(authorHex))
  }

  /** Changes when a guest's sign-in becomes known or lasts longer (signals held for an unknown sender are looked at again). */
  get signedInGuestsVersion(): number {
    return this.#signedInGuestsVersion
  }

  /** The request of this person that is called `name`, on each of their devices the same: the domain counts it once (docs/ENTRY_FORMAT.md §3). */
  requestNamed(name: string, ends: number | null): EntryRequest {
    const person = this.#authorityView?.account(this.identity.id, Number.MAX_SAFE_INTEGER) ?? this.#guestCredential?.accountId ?? hexToBytes(this.identity.id)
    return { id: requestId(hexToBytes(this.logId), person, name, ends), ends }
  }

  /** One entry to fold on its own, by the newest rules or as of `position`. `unlimited`: a guest may write as much as they like. */
  #trialOf(domain: string, entry: LogEntry, { position = Number.MAX_SAFE_INTEGER, unlimited }: { readonly position?: number; readonly unlimited?: boolean } = {}): FoldRow {
    return { entry, rules: this.#rulesAt(domain, { position, dateMs: entry.head.at! }, unlimited) }
  }

  /**
   * What the log's rules say in `domain` at a place (`LogAuthorityView.rulesAt`). A session that hasn't read them yet (simulation, peers that reconcile directly) decides nothing:
   * what it folds then is provisional, and is folded again under them once it syncs.
   */
  #rulesAt(domain: string, place: RulesPlace, unlimited = false): LogRules {
    const view = this.#authorityView, unread = this.readRules ? {} : { unread: true as const }
    const fuel = this.#factFuel(domain, view?.atTime(place.position, place.placeMs).registers)
    if (view === null) return {
      ...unread, fuel: () => fuel, admit: () => ({}), standsAs: () => ({}), can: (_who, word) => (isWord(word) ? true : null), words: () => [...LOG_WORDS].sort(), holders: () => [], inCircle: () => false, domainOf: name => this.domainOf(name),
      introduces: (author, account) => ({ holds: true, free: true, binds: false, owner: account === null ? deviceSubjectOf(author) : `acct:${account}`, trusted: true, key: deviceSubjectOf(author) }),
      interpreter: name => (name === DEFAULT_INTERPRETER ? this.#genesis.interpreter : null),
    }
    const rules = view.rulesAt(domain, place, {
      fuel: () => fuel, signedIn: entry => { this.#noteSignedInGuest(entry) },
      proven: (verifier, statement, stark) => {
        const regs = view.atTime(place.position, place.placeMs).registers
        if (domainUsesAt(regs, domain, place.position)?.includes(verifier) !== true) return 'unlisted'
        const seg = registryAt(regs, verifier, place.position, placeOfDomain(domain))
        if (seg === undefined || seg.registry !== 'proof' || seg.ref !== ZK_SHOWN_VERIFIER_REF || seg.profile !== ZK_SHOWN_PROFILE) return 'unlisted'
        return this.#zkRuntime === null ? 'not-loaded' : this.#zkRuntime.checkRaw(statement, stark)
      },
    })
    return { ...rules, ...unread, ...(!unlimited ? {} : {
      admit: (entry: LogEntry, topic: string) => {
        const standing = rules.admit(entry, topic)
        if (standing?.guest === undefined) return standing
        const { limits: _, ...guest } = standing.guest
        return { ...standing, guest }
      },
    }) }
  }

  /**
   * Offline-first authoring: the entry is signed at once with no network, folded here (`DomainFoldEngine`, provisional),
   * and queued for the next sync.
   */
  authorCommand(params: Omit<Parameters<typeof AuthorCommandFn>[1], 'domain'>): Promise<AuthoredWrite> {
    return this.#whileOpen(() => this.#requested(async () => {
      const domain = this.domainOfAll([params.topic, ...(params.more ?? []).map(({ topic }) => topic)])
      const write = (content = params.content): Promise<AuthoredWrite> => {
        const args = { ...params, domain, ...(content !== undefined ? { content } : {}) }
        return authoring.now !== null
          ? authoring.now.authorCommand(this.#authoringAccess, args)
          : authoring().then(m => m.authorCommand(this.#authoringAccess, args))
      }
      const engine = this.#engines.get(domain), hash = engine?.programAt(params.topic), names = params.content ?? [], programs = this.#modulePrograms
      // In a private domain the sealed copies go out of what this device keeps as private, and to a batch program of all that may not lie open
      const sealed = names.length > 0 && programs !== null && this.#states.epochs(domain) !== null
      if (params.shown !== undefined) await this.#takeShown(params.shown)
      return sealed ? write(await (await this.#ownContent()).names(domain, names, params.authorTimeMs, hash !== undefined && isBatch(programs.get(hash, domain)))) : write()
    }))
  }

  /** Show a root that somebody signed for a source of the domain of `name`, with no command beside it. */
  authorSource(name: string, { shown, authorTimeMs }: { readonly shown: ShownWithKeys; readonly authorTimeMs?: number }): Promise<AuthoredWrite> {
    return this.#whileOpen(() => this.#requested(async () => {
      await this.#takeShown(shown)
      const { commitAuthored } = await authoring(), domain = this.domainOf(name)
      return commitAuthored(this.#authoringAccess, domain, { at: authorTimeMs ?? this.nextAuthorTime(domain), commands: [], shown: shown.rows }, {})
    }))
  }

  /**
   * What a write would do, without making it: the entry is signed as `authorCommand` signs it and
   * folded into a candidate of the domain at this device's local cut (`openCandidate`), never
   * stored, sent or shown to the live engine. Returns each part's outcome and the states after it of
   * the topics in `states`. Like a write, it acts on its topics: the steps this replica left pending that
   * it rests on run first.
   */
  async simulateCommand(params: CandidateSimulationOptions & {
    readonly states?: readonly string[]
    readonly parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
  }): Promise<CommandSimulation> {
    return this.#whileOpen(async () => {
      if (params.shown !== undefined) await this.#takeShown(params.shown)
      const topics = params.parts.map(p => p.topic), domain = this.domainOfAll(topics)
      return this.#onFolded(domain, topics, params.signal, async pending => (await branches()).simulateCommand(this.#branchesAccess, { ...params, domain, trial: pending }))
    })
  }

  /** What `run` finds on this device's state of `domain`, once all that `topics` rest on is folded. `pending`: other entries wait. */
  #onFolded<T>(domain: string, topics: readonly string[], signal: AbortSignal | undefined, run: (pending: boolean) => Promise<T>): Promise<T> {
    return this.#whileOpen(async () => {
      await this.arrived([domain], signal)
      if (this.#pendingSteps.has(domain)) await this.#withDomainLock(domain, () => this.#actOnPending(domain, this.#untilFolded(domain, topics)))
      for (;;) {
        const pending = this.#pendingSteps.has(domain)
        try {
          return await run(pending)
        } catch (err) {
          // Its programs read another topic that waits
          if (!(err instanceof FoldInterruptedError) || err.reason !== 'fact-unfinished' || !await this.#withDomainLock(domain, () => this.#actOnPending(domain, once(topics)))) throw err
        }
      }
    })
  }

  /** `domain` as it will be once `drafts` are entries of their authors (log-drafts.ts). It stays as it is, whatever the log does meanwhile. */
  withDrafts(domain: string, drafts: readonly { readonly by: PrincipalId; readonly says: DraftSays }[]): Promise<DomainWithDrafts> {
    return this.#onFolded(domain, [...new Set(drafts.flatMap(d => d.says.commands.map(c => c.topic)))], undefined, async pending =>
      (await branches()).withDrafts(this.#branchesAccess, domain, drafts, pending))
  }

  /** What entries of this device in `domain` say of it as a guest now. */
  guestNotes(domain: string): readonly EntryStatement[] { return this.#guestCredentialNotes(this.#domainSpecs.get(domain)!) }

  #written: ((author: PrincipalId, request: string, atMs: number) => void) | null = null

  /** Tells `listener` of each entry that comes to be held here, by whom and for which request it is. */
  onWritten(listener: (author: PrincipalId, request: string, atMs: number) => void): void { this.#written = listener }

  /**
   * Make a write that perhaps changes nothing (`readOrWrite`): what it answers if its programs end soon and only read, or what `write` made of it. `write` authors
   * the same commands as the same request, dated `authorTimeMs`, with `running`: then the run that began here is the one of its fold too. It calls `sent` once the entry is stored.
   */
  readOrWrite<T>(params: CandidateSimulationOptions & {
    readonly parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
    readonly request: EntryRequest
    readonly authorTimeMs: number
  }, write: (sent: () => void) => Promise<T>): Promise<{ readonly read: CommandSimulation } | { readonly written: T }> {
    // No vote of this device closes past its date before it is out
    const writing = this.#startWriting(this.domainOfAll(params.parts.map(p => p.topic)), params.authorTimeMs)
    return readOrWrite({ run: signal => this.simulateCommand({ ...params, signal }), reads: found => found.onlyRead, write: () => write(() => { writing.end() }), signal: params.signal })
      .finally(() => { writing.end() })
  }

  /**
   * An isolated candidate of a domain: a copy of this device's local cut (settled entries, then
   * pending ones) that writes fold onto apart from the live state. Each `simulate` signs its parts
   * as `authorCommand` would and folds them onto a fresh copy of the candidate's base, through the
   * same engine and programs as the log; nothing is stored, sent or shown to the live engine. The
   * base stays as it was when the candidate opened, whatever the log does meanwhile. With `after` it shows
   * what a change of the log's programs would do before anybody carries it out.
   */
  openCandidate(name = ROOT_TOPIC, options: CandidateOptions = {}): Promise<DomainCandidate> {
    return this.#whileOpen(async () => {
      await this.arrived([this.domainOf(name)])
      return (await branches()).openCandidate(this.#branchesAccess, this.domainOf(name), options)
    })
  }

  /**
   * Open a stateful local in-memory branch over `domain`'s real `DomainFoldEngine`.
   * Runs real bindings, derivations (`chronolog:derive`), and `applyFrom` without mutating or
   * publishing to the parent log, and can reset/rebase onto the parent log's latest state, or onto
   * `base` (a past moment's engine, `branchBaseAt`) when it starts from one.
   */
  async openBranch(name = ROOT_TOPIC, options: SessionOpenBranchOptions = {}): Promise<SessionBranchEngine> {
    this.#assertOpen()
    await this.arrived([this.domainOf(name)])
    const branch = await (await branches()).openBranch(this.#branchesAccess, this.domainOf(name), options)
    // The session closes it on `close` unless its holder did first
    const close = branch.close.bind(branch)
    branch.close = () => { this.#openBranches.delete(branch); close() }
    if (this.#closing !== null) branch.close()
    this.#assertOpen()
    this.#openBranches.add(branch)
    return branch
  }

  /** A topic's `query(state, input, ctx)` against `engine`'s state, through the program the engine binds. */
  async #queryEngine(engine: DomainFoldEngine, topic: string, input: unknown, programs = this.#modulePrograms): Promise<unknown> {
    const hash = engine.programAt(topic)
    const program = hash === undefined ? undefined : programs?.get(hash, engine.domain)
    if (isBatch(program)) return program.ask(input, name => engine.batchTopic(name), topic, this.#now())
    if (program === undefined || engine.getBinding(topic) === undefined) throw topicNotQueryable(topic)
    const read = this.#programReadContext(engine, topic)
    return this.#faultingIn(read.source, () => program.query(engine.getTopicState(topic), input, read), read.read)
  }

  /**
   * Run a read, fetching from the log the content it reaches for and does not hold (a checkpoint
   * carries content by reference), then reading again: the node it missed, with a window of its
   * siblings, never what they link. A node the log does not hold fails the read. `topics`: those the read has asked for so far.
   */
  async #faultingIn<T>(source: ReadSource, read: () => Promise<T>, topics: ReadonlySet<string>): Promise<T> {
    const tried = new Set<string>()
    let windows = 0
    for (;;) {
      try { return await read() } catch (err) {
        if (err instanceof TopicPageMiss) { await err.page.hydrate(); continue }
        const rec = err !== null && typeof err === 'object' ? err as { readonly code?: unknown; readonly hash?: unknown; readonly kind?: unknown; readonly parent?: unknown; readonly nodes?: unknown } : {}
        const hash = (rec.code === 'MISSING_DEPENDENCY' || rec.code === 'CAS_MISSING_NODE') && typeof rec.hash === 'string' ? rec.hash : null
        const cas = this.#modulePrograms?.options.cas
        const host = this.host
        if (hash === null || tried.has(hash) || cas === undefined || host === null || tried.size >= 4096) throw err
        tried.add(hash)
        if (source.label === 'public') await this.#states.refuseForeign([hash, ...Array.isArray(rec.nodes) ? rec.nodes as readonly string[] : []])
        // Nodes read alone with it (a run's package roots), in one round trip
        if (Array.isArray(rec.nodes) && rec.nodes.length > 1) {
          const alone = (rec.nodes as readonly string[]).filter(h => h === hash || !tried.has(`alone:${h}`))
          for (const h of alone) tried.add(`alone:${h}`)
          if (await this.fetchContent(alone, undefined, { links: false, isPublic: source.label === 'public' }).then(() => true, () => false)) continue
        }
        // One that goes on and on goes through a whole table, whose pages lie in any order: it gets twice as many each time
        const window = Math.min(READ_AHEAD_REQUEST_NODES * 2 ** Math.max(0, ++windows - READ_AHEAD_LOOKUPS), READ_AHEAD_SCAN_NODES)
        const batch = this.#readAheadWindow(source, cas, hash, window, topics, window > READ_AHEAD_REQUEST_NODES)
        if (batch.length > 1) {
          await this.#fetchBeside(source, cas, host, batch).catch(() => 0)
          if (await cas.getRaw(hash, partitionOf(source)) !== null) continue
        }
        // Cold SQLite root fault (manifest -> interior -> leaves): expand one bounded closure
        // (up to 128 KiB) in a single RTT instead of 3 serial RTTs for small databases while
        // never over-fetching multi-megabyte tables.
        if (rec.kind === 'sqlite' && rec.parent === undefined && windows === 1) {
          await this.fetchContent([hash], undefined, { isPublic: source.label === 'public', maxBytes: 131_072 })
        } else {
          await this.fetchContent([hash], undefined, { links: false, isPublic: source.label === 'public' })
        }
      }
    }
  }

  /** Build read-only sibling domain snapshots gated by `flowRulePermitsRead` (omitted for single-domain logs). */
  #queryDomains(
    readerLabel: string,
    entries: Iterable<readonly [string, { readonly label: string; readonly states: ReadonlyMap<string, unknown>; readonly topicPrograms: ReadonlyMap<string, string>; readonly foldHeads: DomainFoldHeads }]>,
  ): Readonly<Record<string, DomainReadSnapshot>> | undefined {
    const list = [...entries]
    if (list.length <= 1) return undefined
    const out: Record<string, DomainReadSnapshot> = {}
    for (const [domain, info] of list) {
      if (!flowRulePermitsRead(readerLabel, info.label)) {
        out[domain] = { label: info.label, casPartition: 'private', forbidden: true, topics: {} }
        continue
      }
      const topicBindings = this.#modulePrograms?.bindingsFor(domain, info.topicPrograms)
      out[domain] = {
        label: info.label,
        casPartition: info.label === 'public' ? 'public' : 'private',
        topics: queryTopics(info.states) as Readonly<Record<string, JsonValue>>,
        ...(topicBindings === undefined ? {} : { topicBindings }),
        foldHeads: info.foldHeads,
      }
    }
    return out
  }

  /**
   * What a read hands a topic's program besides its state: the topic's results, the domain's topics, the program each
   * topic runs and the latest grants, the surfaces a write's fold context hands it
   * (`ProgramReadContext`), so nested reads and SQL `chronolog_*` functions answer alike.
   */
  #programReadContext(engine: DomainFoldEngine, topic: string, { states = engine.topicStates(), topicPrograms = engine.topicPrograms(), authorityTimeMs = Number.MAX_SAFE_INTEGER, finalOnly = false }: {
    readonly states?: ReadonlyMap<string, unknown>; readonly topicPrograms?: ReadonlyMap<string, string>; readonly authorityTimeMs?: number; readonly finalOnly?: boolean
  } = {}): ProgramQueryOptions & { readonly source: ReadSource; readonly read: ReadonlySet<string> } {
    const read = new Set([topic])
    const siblingList: Array<readonly [string, { readonly label: string; readonly states: ReadonlyMap<string, unknown>; readonly topicPrograms: ReadonlyMap<string, string>; readonly foldHeads: DomainFoldHeads }]> = []
    if (this.#domainSpecs.size > 1) {
      for (const [d, spec] of this.#domainSpecs) {
        if (d === engine.domain) {
          siblingList.push([d, { label: engine.label, states, topicPrograms, foldHeads: engine.foldHeads() }])
          continue
        }
        const label = domainLabel(spec)
        const sib = finalOnly ? this.#settledEngines.get(d)?.engine : this.#engines.get(d)
        if (sib !== undefined) {
          siblingList.push([d, { label: sib.label, states: sib.topicStates(), topicPrograms: sib.topicPrograms(), foldHeads: sib.foldHeads() }])
        } else if (!flowRulePermitsRead(engine.label, label)) {
          siblingList.push([d, { label, states: new Map(), topicPrograms: new Map(), foldHeads: { known: false, topics: new Map(), authors: new Map() } }])
        }
      }
    }
    const domains = this.#queryDomains(engine.label, siblingList)
    return {
      source: { label: engine.label, topicStates: () => states },
      read,
      topic,
      label: engine.label,
      topics: queryTopics(states, name => read.add(name)),
      topicPrograms,
      whoMay: this.#authorityView?.whoMay(authorityTimeMs),
      foldHeads: engine.foldHeads(),
      results: engine.getTopicResults(topic),
      ...(domains === undefined ? {} : { domains }),
    }
  }

  /**
   * What `topic`'s newest commands returned as their `result`, oldest first (the last `limit`): as
   * many as its program keeps (`config.results`), in the local state.
   */
  async results(topic: string, options: { readonly limit?: number } = {}): Promise<readonly WriteResult[]> {
    this.#assertOpen()
    const domain = this.readDomainOf(topic)
    if (domain === undefined) throw unknownTopic(topic)
    if (options.limit !== undefined && (!Number.isSafeInteger(options.limit) || options.limit < 1)) throw new Error('RESULTS_LIMIT_INVALID')
    await this.arrived([domain])
    if (this.#deferredFoldDomains.has(domain)) await this.flushDeferredFolds(domain)
    return structuredClone(this.#engines.get(domain)!.ahead.getTopicResults(topic).slice(-(options.limit ?? RESULTS_MAX)))
  }

  /** The entry id of `topic`'s last accepted write in the local state; `null` while none changed it. */
  topicLastOp(topic: string): string | null {
    return this.#engines.get(this.domainOf(topic))?.ahead.getTopicLastOp(topic) ?? null
  }

  /**
   * Synchronize with host:
   *  1. Flush pending offline outbox (with automatic honest-offline-writer rewrap retry on
   *     `EPOCH_ROTATION_REQUIRED`!).
   *  2. Pull sequenced catch-up entries via `pullAfter`, decrypt, and converge local fold state.
   * Pass `afterBoot` only when continuing the same sync immediately after `bootFromHost`.
   * `told`: whoever calls says by `mayLack` where the service may have something new, by its notices (`LogChangeNotice`) or because it can't tell.
   * Only there it is asked for entries; the rest of a sync is done for every domain.
   */
  async syncWithHost(afterBoot?: BootResponse, { told = false, keepBoxless = false }: { readonly told?: boolean; readonly keepBoxless?: boolean } = {}): Promise<SessionSyncResult> {
    this.#assertOpen()
    if (afterBoot === undefined && !keepBoxless) this.#knownBoxes = null
    return this.#requested(async () => {
      const first = await this.#syncWithHostOnce(afterBoot === this.#at.lastBoot ? afterBoot : undefined, told)
      for (const domain of this.#ownUndecided.keys()) this.#tellDeadlines(domain)
      this.#lookAtAsks()
      // Steps that waited long enough for a claim run here now
      await this.#resolveDuePending()
      // Those that could not be signed before
      this.#claimsDue()
      this.#timesCaughtUp += 1
      if (this.#namesUnmade.size === 0) return first
      for (const domain of new Set(this.#pendingOutbox.flatMap(item => this.#namesUnmade.has(item.factId) ? [item.domain] : []))) await this.flushDeferredFolds(domain)
      const again = await this.publishPending()
      this.#namesUnmade.clear()
      return { ...first, pushedCount: first.pushedCount + again.pushedCount, rewrappedCount: first.rewrappedCount + again.rewrappedCount, rejected: [...first.rejected, ...again.rejected] }
    })
  }

  /** How often this device caught up with the service. */
  #timesCaughtUp = 0
  /** Writes that name content which nobody within reach has, and how often this device had caught up when the service said so. */
  readonly #namesUnmade = new Map<string, number>()

  /**
   * Whether the write `factId`, which the service refused for content that nobody within reach has, stays in the outbox. What a run makes goes out with no
   * entry, and whoever hears of the run makes it too. So this device catches up first, and the write goes once more: then it has the content, or nobody will.
   */
  #mayStillMake(factId: string): boolean {
    const at = this.#namesUnmade.get(factId)
    if (at !== undefined && at < this.#timesCaughtUp) { this.#namesUnmade.delete(factId); return false }
    this.#namesUnmade.set(factId, this.#timesCaughtUp)
    return true
  }

  readonly #claimedListeners = new Set<() => void>()

  /** When claims go out, by itself: `OwedClaims` says when. No sync sends them earlier. */
  #claimsDue(): void {
    this.#due.drop('claims')
    if (this.#closing !== null || this.#owed.size === 0) return
    const at = this.#owed.dueAt(), ms = Math.max(0, at - this.#now())
    if (at === Number.POSITIVE_INFINITY) return
    this.#due.in('claims', ms, () => {
      this.#claim(() => this.#owed.take(Math.max(at, this.#now()))).then(claims => {
        if (this.#closing !== null) return
        if (claims > 0) for (const tell of this.#claimedListeners) tell()
        // Somebody may wait for more, or it is another device's turn first
        this.#claimsDue()
        // Where it fails they are owed on, and the next fold or sync tries again
      }, () => undefined)
    }, { awaited: ms <= CLAIMS_TOGETHER_MOST_MS })
  }

  /** `listener` hears each time claims went into the outbox by themselves: they go to the service with the next `publishPending` or sync. */
  onClaimed(listener: () => void): () => void {
    this.#claimedListeners.add(listener)
    return () => { this.#claimedListeners.delete(listener) }
  }

  /**
   * Claim all that this device ran and nobody claimed: one entry of claims per domain. Returns how many claims it queued. That happens by itself where somebody
   * needs it (`#claimsDue`), so no app calls this: it is for `close` (`leaving`: only what the others would lack), and for tests that want the claims now.
   */
  publishAttestations({ leaving = false }: { readonly leaving?: boolean } = {}): Promise<number> {
    return this.#whileOpen(() => this.#claim(() => this.#owed.take(this.#now(), leaving ? { leaving } : { all: true })))
  }

  #claim(take: () => ClaimsTaken): Promise<number> {
    // One after the other, so that whoever asks finds those too that are being signed
    const run = this.#claiming.then(async () => {
      const taken = take()
      return taken.runs.size + taken.builds.size === 0 ? 0 : (await import('./derivation-claims.js')).claimTaken(this.#derivationAccess, this.#owed, taken)
    })
    this.#claiming = run.catch(() => 0)
    return run
  }

  #claiming: Promise<number> = Promise.resolve(0)

  #publishing: Promise<SessionSyncResult> | null = null

  /** Send the current durable outbox without waiting for a history pull. Concurrent callers share the same batch. */
  publishPending(): Promise<SessionSyncResult> {
    this.#assertOpen()
    this.#publishing ??= this.#requested(async () => { await this.#sealing; return this.#publishInOrder() }).finally(() => { this.#publishing = null })
    return this.#publishing
  }

  /**
   * Send the outbox. A write older than its window may be refused by now: what the signers said is
   * read first, so it is written again before the later ones go (`#requeueNow`). A long outbox can
   * grow that old while it is sent: the rest then waits for the same.
   */
  async #publishInOrder(): Promise<SessionSyncResult> {
    let sum: SessionSyncResult | null = null, gaveBatches = false
    // One answer for all of it, where a log that the service has had several made without it
    if (this.#begins === null) await this.#sendTogether()
    const together = this.#together.writes
    this.#together.writes = 0
    const refused = await this.#sendChanges()
    for (;;) {
      let round: Awaited<ReturnType<typeof publishOutbox>>
      try {
        round = await publishOutbox(this.#syncAccess, await this.#checkLateWrites())
      } catch (err) {
        this.#at.answers = false
        throw err
      }
      const { agedMeanwhile, ordered, ...sent } = sum === null ? { ...round, pushedCount: round.pushedCount + together, rejected: [...refused, ...round.rejected] } : round
      if (sent.rejected.some(r => r.factId.startsWith('domain:'))) this.#at.answers = false
      else if (sent.pushedCount > 0) this.#at.answers = true
      sum = sum === null ? sent : { ...sent, pushedCount: sum.pushedCount + sent.pushedCount, rewrappedCount: sum.rewrappedCount + sent.rewrappedCount, rejected: [...sum.rejected, ...sent.rejected] }
      if (ordered && !gaveBatches) {
        // The service goes by the rights at the entry's date. Once it has the batch that names the entry, it takes it
        gaveBatches = true
        await this.pullCertificates()
        await this.pushCertificates()
        // What stays in the outbox is heard of again
        sum = { ...sum, rejected: sum.rejected.filter(r => !this.#pendingOutbox.some(item => item.factId === r.factId)) }
        continue
      }
      if (!agedMeanwhile) return sum
    }
  }

  async #syncWithHostOnce(afterBoot: BootResponse | undefined, told: boolean): Promise<SessionSyncResult> {
    const caughtUp = this.pendingCount === 0 ? afterBoot : undefined
    const published = await this.publishPending()
    if (told && caughtUp === undefined) await this.#askNews()
    return syncWithHostOnce(this.#syncAccess, published, caughtUp, told)
  }

  readonly #pseudonymIds = new WeakMap<Uint8Array, Uint8Array>()

  /** The pseudonym this member hides behind in an epoch, or null: it was given none. Its key is learned here, since it goes out beside what it signs. */
  #pseudonymFor(group: string, epoch: string): { readonly seed: Uint8Array; readonly by: Uint8Array } | null {
    const seed = this.#pseudonymSeeds.get(`${group}@${epoch}`)
    if (seed === undefined) return null
    let by = this.#pseudonymIds.get(seed)
    if (by === undefined) {
      const key = mldsa65PublicKeyFromSeedSync(seed)
      this.keys.add(key)
      this.#pseudonymIds.set(seed, by = principalIdSync(key))
    }
    return { seed, by }
  }

  /**
   * Put the content entries declare (`declaredContent`) on the log before they go out, when
   * this device holds it: the service refuses an entry whose declared content it lacks
   * (`CONTENT_UNAVAILABLE`). Content this device lacks, or may not put, is left for the service to judge.
   */
  #publishDeclaredContent(domain: string, entries: readonly LogEntry[]): Promise<void> {
    return authoring.now !== null
      ? authoring.now.publishDeclaredContent(this.#authoringAccess, domain, entries)
      : authoring().then(m => m.publishDeclaredContent(this.#authoringAccess, domain, entries))
  }

  /** This device's entries by the request they carry (`ownEntryFor`, `revisedWrite`): several where one was written again. */
  readonly #ownRequests = new Map<string, Map<string, { readonly domain: string; readonly t: number }>>()

  #noteOwnRequest(domain: string, { id, by, head, request }: LogEntry): void {
    if (request === null || by !== this.identity.id) return
    const own = { domain, t: head.at! }, entries = this.#ownRequests.get(request.id)
    if (entries === undefined) this.#ownRequests.set(request.id, new Map([[id, own]]))
    else entries.set(id, own)
  }

  /** The entries held that this device signed for `request`, in `domain` or anywhere. */
  #ownEntriesOf(request: string | undefined, domain?: string): { readonly factId: string; readonly domain: string; readonly t: number }[] {
    const entries = request === undefined ? undefined : this.#ownRequests.get(request)
    if (entries === undefined) return []
    for (const [id, own] of entries) if (this.#entries.known.get(own.domain)?.has(id) !== true) entries.delete(id)
    return [...entries].flatMap(([factId, own]) => domain === undefined || own.domain === domain ? [{ factId, ...own }] : [])
  }

  /**
   * The newest entry this device holds that it signed for `request` (`EntryRequest.id`, the
   * caller's operation id), or null. A write is stored before its operation record is (the
   * app's index): one stored when the page closed between the two has no record, and a retry under
   * its operation id finds it here instead of signing the request a second time. The index is kept
   * as entries are first held, whichever way they come (restored, authored, pulled, a sibling tab's
   * through the shared store, a peer's), and one from before this device's own base stands in its
   * store by that id: one lookup, never a scan.
   */
  async ownEntryFor(request: string): Promise<{ readonly domain: string; readonly entry: LogEntry } | null> {
    const found = this.#ownEntriesOf(request).reduce<{ readonly domain: string; readonly factId: string; readonly t: number } | null>((newest, f) => newest === null || f.t >= newest.t ? f : newest, null)
    const own = found === null ? this.#startedOwn.size === 0 ? null : await this.#store?.ownEntryFor(request) ?? null
      : { domain: found.domain, entry: this.#entries.known.get(found.domain)!.get(found.factId)! }
    return own === null || this.#refusedWrites.has(own.entry.id) ? null : own
  }

  /**
   * What the log's administrators took back in `domain`, as far as the authority is final: ids of withdrawn and
   * of hidden entries, whether this device ever held them or not. For whoever keeps a copy of
   * `finalCommands`: a withdrawn entry is in that list no more, so its row has to go by this one, also after
   * a long time away. A private domain's entry may stand here by its entry's id alone (`StoredLogEntry.entryFactId`)
   * where neither this device nor the administrator's held it.
   */
  takenBack(name = ROOT_TOPIC): { readonly withdrawn: ReadonlySet<string>; readonly hidden: ReadonlySet<string> } {
    const domain = this.domainOf(name)
    this.#assertOpen()
    if (!this.#domainSpecs.has(domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    const view = this.#authorityView, cut = this.#authorityFinal()
    if (view === null || cut < view.startsAtMs) return { withdrawn: new Set(), hidden: new Set() }
    const { withdrawn, hidden } = view.registersAt(cut), known = this.#entries.known.get(domain)
    const named = (keys: ReadonlyMap<string, unknown>) => {
      const ids = new Set(factsNamedIn(keys, domain))
      if (ids.size > 0) for (const id of known?.keys() ?? []) if (this.#entries.outerIds(domain, id).some(alias => ids.has(alias))) ids.add(id)
      return ids
    }
    return { withdrawn: named(withdrawn), hidden: named(hidden) }
  }

  /** Why `factId` does not count, if it is refused: by the service, as late, or since the log withdrew it. */
  refusalOf(factId: string): { readonly domain: string; readonly code: string; readonly reason?: string } | undefined {
    const refused = this.#refusedWrites.get(factId)
    if (refused !== undefined) return refused
    for (const [domain, facts] of this.#entries.known) if (facts.has(factId) && this.withdrawal(domain, factId) === 'final') return { domain, code: 'withdrawn', reason: 'the log withdrew it' }
    // Refused as late by its domain's signers, or as dated before the log's genesis (docs/FINALITY.md): it never enters the log
    for (const domain of this.#decisions.keys()) {
      if (this.#workedOut(domain)?.decisions.get(factId) !== 'refused') continue
      const entry = this.#held(domain)?.get(factId)
      if (entry !== undefined && entry.head.at! < this.#genesis.createdAtMs) {
        return { domain, code: 'before_genesis', reason: 'authored before the log was created' }
      }
      return { domain, code: 'late', reason: 'authored before a closed window' }
    }
    return undefined
  }

  readonly #refusedWrites = new Map<string, { readonly domain: string; readonly code: string; readonly reason?: string; readonly commandId?: string }>()

  /** Settled entries this session skipped because they could not be read, newest last (bounded). */
  invalidEntries(): readonly InvalidLogEntry[] {
    return this.#invalidEntries.slice()
  }

  #noteUnreadable({ domain, id, copy, at }: StoredLogEntry, why: 'broken' | 'unsigned'): void {
    this.#invalidEntries.push({ domain, factId: id, authorTimeMs: at, reason: why === 'broken' ? 'ENTRY_BROKEN: it does not open, or what is in it is no entry' : 'ENTRY_UNSIGNED: somebody it names did not sign it' })
    if (this.#invalidEntries.length > MAX_INVALID_ENTRY_DIAGNOSTICS) this.#invalidEntries.shift()
    if (why === 'broken') this.#noteVoidEntry(domain, copy)
  }

  /** Per domain, the copies no reader can read as an entry: votes and batches that name one go on without it. */
  readonly #voidEntries = new Map<string, Set<string>>()

  #noteVoidEntry(domain: string, copy: string): void {
    let ids = this.#voidEntries.get(domain)
    if (ids === undefined) this.#voidEntries.set(domain, ids = new Set())
    if (ids.has(copy)) return
    ids.add(copy)
    this.#votesMoved.add(domain)
    this.#store?.putVoidEntry(domain, copy)
  }

  readonly #checkpointBases = new Map<string, LogBase>()
  /** What was voted on each domain (the authority domain included), and this device's own chains. */
  readonly #votes: SessionVotes
  readonly #members: SessionMembers
  /** Domains whose votes may decide something else since they were last folded. */
  readonly #votesMoved = new Set<string>()
  /** Per domain, what its votes decide by now (`decideVotes`): decided entries never change. Folding, voting and writing go by it; readers go by `#workedOut`. */
  readonly #decisions = new Map<string, DomainDecisions>()

  /** What this device has worked out of `domain`: decided, and in everything it shows. The authority's registers are read with each decision. */
  #workedOut(domain: string): DomainDecisions | null {
    return (domain === AUTHORITY_DOMAIN ? this.#decisions.get(domain) : this.#shownFolds.get(domain)?.decided) ?? null
  }

  /** `domain` starts from a state through `throughMs` (none: from the genesis): of the votes held, and of all that come, those dated later count. */
  #startVotes(domain: string, throughMs: number | undefined): void {
    this.#votes.startAt(domain, throughMs)
    this.#votes.take(domain, this.votesOn(domain))
    this.#forgetDecided(domain)
  }

  /** Start `domain`'s heights where its state's chain stands. */
  #startLane(domain: string, { log: { chain, settled }, since, positionMs }: LogBase): void {
    if (chain === null) return
    this.#lanes.startAt(domain, { chain, settled, ...(since !== undefined ? { since } : {}) })
    this.#lanePositions.set(domain, { at: positionMs, ms: chain.atMs })
  }

  /** The last rows made for each domain, and of what: the next ones go on from there. */
  readonly #logRowsMade = new Map<string, { readonly from: LogRows; readonly ids: readonly string[]; readonly rows: LogRows }>()

  /** What the log goes by once the first `count` settled entries of `domain` since its base are folded, with what is withdrawn and where the chain stands now (log-rows.ts). */
  #logRows(domain: string, count: number): LogRows {
    const from = this.#checkpointBases.get(domain)?.log ?? NO_LOG_ROWS, history = (this.#settledHistory.get(domain) ?? []).slice(0, count)
    if (history.length !== count) throw new Error(`SETTLED_HISTORY_SHORT: ${domain} has ${history.length} of ${count}`)
    const made = this.#logRowsMade.get(domain), on = made !== undefined && made.from === from && made.ids.length <= count && made.ids.every((id, i) => history[i]!.factId === id) ? made : undefined
    const fresh = history.slice(on?.ids.length ?? 0)
    const now = { withdrawn: this.#withdrawnNow(domain).size, chain: this.#laneRecord(domain) === undefined ? from.chain : this.#lanes.chainRow(domain) }
    const lane = this.#laneRecord(domain), at = new Map(lane?.order.map((id, i) => [id, i]))
    const rows = logRowsAfter(on?.rows ?? from, fresh.map(({ factId, entry }): FoldedEntry => {
      const t = entry.head.at!, place = at.get(factId)
      return { id: factId, t, ...(place === undefined ? {} : { batch: { reachedMs: reachedBy(lane!, place) } }) }
    }), now)
    this.#logRowsMade.set(domain, { from, ids: history.map(r => r.factId), rows })
    return rows
  }

  /** The finality verifier runtime: per domain and binding segment, the verifier state and decision record. */
  #verifierRuntime: SessionFinality | null = null

  /** The registry finality verifier jets are asked from first (`LogSessionOptions.finalityJets`). */
  readonly #finalityJets: VerifierJetRegistry | null | undefined

  /**
   * The finality runtime's own standard verifier jets: their hits, audits and divergences (null
   * before its first decision, or with `finalityJets: null`). They answer from a registry of their
   * own, never the shared one.
   */
  finalityJetDiagnostics(): ReturnType<VerifierJetRegistry['diagnostics']> | null {
    return this.#verifierRuntime?.runtime.standardJets?.diagnostics() ?? null
  }

  get #verifiers(): SessionFinality {
    return this.#verifierRuntime ??= new SessionFinality({
      ...(this.#finalityJets !== undefined ? { jets: this.#finalityJets } : {}),
      // A program the sandbox needed has loaded: decide its domain again (nothing waited for it)
      onProgramReady: domain => { if (this.#closing === null) void this.#refold([domain]).catch(() => undefined) },
      loadBody: ref => this.#loadProgramBody(ref),
    })
  }

  #laneRuntime: SessionLanes | null = null

  /** The rules where somebody orders them (`#readyOrders`). */
  #rules: OrderedRules | null = null
  /** Whether somebody orders the rules here: they do from the start of the log, or never. */
  #rulesOrdered(): boolean { return hasOrder(this.#finalityBindings(AUTHORITY_DOMAIN)) }
  /** The authority starts from this state. */
  #startAuthority(base: Parameters<LogAuthorityView['installBase']>[0]): void {
    // Kept or signed by an earlier build: judged as if this device had folded every entry itself
    this.#ensureAuthorityView().installBase(base)
    this.#heedDomains()
    const { order } = base.registers
    if (order === null) return
    const { recent, ...chain } = order
    this.#lanes.startAt(AUTHORITY_DOMAIN, { chain: { ...chain, throughMs: chain.atMs }, settled: new Map(recent) })
    this.#rules?.startOver()
  }
  /** Whether `domain` is one of the log's whose batches this device takes. */
  #hasBatches(domain: string): boolean { return domain === AUTHORITY_DOMAIN ? this.#rulesOrdered() : this.#domainSpecs.has(domain) }

  #ordersCode: Promise<void> | null = null
  /** The code for batches is here: it comes with the log's first order, before the entry that brings it is folded. */
  #readyOrders(): Promise<void> {
    return this.#ordersCode ??= Promise.all([import('./log-session-lane.js'), this.#rulesOrdered() ? import('./ordered-rules.js') : null]).then(([{ SessionLanes }, rules]) => {
      this.#laneRuntime = new SessionLanes({
        logId: this.logId,
        loadBody: ref => this.#loadProgramBody(ref),
        onReady: domain => { if (this.#closing === null) void this.#refold([domain]).catch(() => undefined) },
        onSettled: (domain, batch) => { this.#store?.putSettledBatch(domain, batch) },
        onGivenUp: (domain, batches, end) => { this.#batchesGivenUp(domain, batches, end.atMs) },
        onStartOver: domain => { if (!this.#startingOver.has(domain)) void this.#startOver(domain).catch(() => undefined) },
        since: () => this.#contactClock.since(this.#now()),
      })
      if (rules !== null) this.#rules = new rules.OrderedRules(this.logId, this.#ensureAuthorityView(), this.#laneRuntime)
    })
  }
  /** A session that wasn't opened (`open`) decides once that code is here. */
  #onceOrdered(domain: string): DomainDecisions | null {
    void this.#readyOrders().then(() => (this.#closing === null ? this.#refold([domain]) : undefined)).catch(reportFault)
    return this.#decisions.get(domain) ?? null
  }
  get #lanes(): SessionLanes {
    if (this.#laneRuntime === null) throw new Error('ORDERS_NOT_LOADED')
    return this.#laneRuntime
  }

  /** `domain`'s lane segments as the authority states them; null for a domain never on the `settled-sequence` lane. */
  #laneSegments(domain: string): readonly LaneSegment[] | null {
    const bindings = this.#finalityBindings(domain)
    return !hasOrder(bindings) ? null : domain === AUTHORITY_DOMAIN && this.#rules !== null ? [this.#rules.segment()] : laneSegments(bindings)
  }

  /** The lane record of `domain` as last decided; undefined for a domain never on the `settled-sequence` lane. */
  #laneRecord(domain: string): LaneRecord | undefined {
    return this.#laneRuntime === null || this.#laneSegments(domain) === null ? undefined : this.#laneRuntime.record(domain)
  }

  /** Where the bindings of `domain`'s final prefix are read: its cut, or on the lane the authority cut of its last batch. */
  #finalPosition(domain: string, throughMs: number): number {
    const lane = this.#laneRecord(domain)
    return lane === undefined ? throughMs : Math.max(throughMs, lane.chain.authorityMs, this.#lanePositions.get(domain)?.at ?? throughMs)
  }

  /** When the topics of `domain` last got a program or an initial state from the rules, or when it began after the log did, by the authority's final cut; null while neither is so. */
  #boundSince(domain: string): number | null {
    const final = this.#authorityFinal()
    if (this.#authorityView === null || !Number.isFinite(final)) return null
    const registers = this.#authorityView.registersAt(final), began = registers.domainFinality.get(domain)?.[0]?.from
    let since: number | null = began === undefined || began < this.#genesis.createdAtMs ? null : began
    for (const b of registers.bindings.values()) if (b.domain === domain) since = Math.max(since ?? b.sinceMs, b.sinceMs)
    return since
  }

  /**
   * Where a domain the `settled-sequence` lane orders from the start stands before its first batch,
   * as after a batch at the time its bindings are from (`#boundSince`): nobody signs that, it follows from
   * the authority's final entries. Null once a batch settled, and while this device knows of one it has
   * not settled: like every height, 0 is the last only as far as is known here. A device with a
   * service asks it first.
   */
  #start(domain: string): { readonly atMs: number; readonly authorityMs: number; readonly throughMs: number } | null {
    const lane = this.#laneRecord(domain)
    if (lane === undefined || lane.policy === null || lane.chain.height > 0 || lane.finalThroughMs !== null || lane.waiting?.kind !== 'certificate') return null
    if (this.host !== null && this.#online && !this.#at.certificates.has(domain)) return null
    if (this.#at.tips.get(domain) != null || this.sequenceCertificates(domain).length > 0 || this.#lanes.runtime.holdsUnjudged(domain)) return null
    const atMs = this.#boundSince(domain)
    return atMs === null ? null : { atMs, authorityMs: this.#authorityFinal(), throughMs: atMs - lane.policy.windowMs - 1 }
  }

  /** Where a lane domain's final prefix stands: what is folded past it is there at least. */
  readonly #lanePositions = new Map<string, FoldPlace>()

  /** Peer links that serve program bodies (`log-peer-entries.ts`). */
  readonly #bodyPeers = new Set<BodyPeer>()

  readonly #peerSourceListeners = new Set<() => void>()

  /** A peer link that can serve program bodies (and checkpoints); the returned function detaches it. */
  attachBodyPeer(peer: BodyPeer): () => void {
    this.#bodyPeers.add(peer)
    this.#declaredContent.again()
    void this.#retries.now().catch(() => undefined)
    for (const l of [...this.#peerSourceListeners]) {
      try { l() } catch { /* A listener's failure is its own */ }
    }
    return () => { this.#bodyPeers.delete(peer) }
  }

  /** Linked peers that can be asked for checkpoints (`BodyPeer.fetchCheckpoint`). */
  checkpointPeers(): readonly Required<Pick<BodyPeer, 'fetchCheckpoint' | 'settled'>>[] {
    return [...this.#bodyPeers].filter((p): p is BodyPeer & Required<Pick<BodyPeer, 'fetchCheckpoint' | 'settled'>> => p.fetchCheckpoint !== undefined && p.settled !== undefined)
  }

  /** Called each time a peer link attaches as a source; returns the unsubscribe. */
  onPeerSource(listener: () => void): () => void {
    this.#peerSourceListeners.add(listener)
    return () => { this.#peerSourceListeners.delete(listener) }
  }

  /**
   * The checkpoint this device offers linked peers of each domain: the newest one it installed
   * (`installCheckpoints`, from the service or a peer) or published (`notePeerCheckpoint`). Only its
   * votes and the bundle's location are kept; the bundle's content is this device's CAS.
   */
  readonly #peerCheckpoints = new Map<string, LogCheckpoint>()

  /** Offer `checkpoint` to peers if it is newer than the one offered for its domain (and names its bundle). */
  notePeerCheckpoint(checkpoint: LogCheckpoint): void {
    const { domain } = checkpoint
    if (!this.#domainSpecs.has(domain) || checkpoint.bundle === undefined) return
    const held = this.#peerCheckpoints.get(domain)
    if (held !== undefined && held.throughMs >= checkpoint.throughMs) return
    this.#peerCheckpoints.set(domain, checkpoint)
    this.#store?.putPeerCheckpoint(domain, checkpoint)
  }

  /**
   * The checkpoint of `domain` for a peer that asked: its votes, every CAS node its hints reach (as
   * stored: ciphertext of a private domain's), and of what goes along with them what is here; or null
   * when this device offers none or no longer holds its hints, or it is larger than `maxBytes`. The peer
   * checks everything (`installCheckpoints`); the link sends it only to a peer that may read the
   * domain.
   */
  async peerCheckpoint(domain: string, maxBytes: number): Promise<{ readonly checkpoint: LogCheckpoint; readonly keys: readonly WholeKey[]; readonly nodes: readonly TransferredCasNode[] } | null> {
    this.#assertOpen()
    const checkpoint = this.#peerCheckpoints.get(domain)
    const cas = this.#modulePrograms?.options.cas
    if (checkpoint?.bundle === undefined || checkpoint.bundle.roots.length === 0 || cas === undefined) return null
    const nodes: TransferredCasNode[] = []
    let bytes = 0
    for (const hash of await cas.reachableExcept(checkpoint.bundle.roots, new Set())) {
      // A node this device no longer holds (the walk names it but cannot read it): no bundle here
      const got = await cas.getTransferBody(hash, 'none')
      if (got === null) return null
      bytes += got.body.byteLength
      if (bytes > maxBytes) return null
      nodes.push({ hash, encoded: got.body, partition: 'public' })
    }
    for (const hash of [...checkpoint.bundle.first ?? [], ...checkpoint.bundle.programs ?? []]) {
      const encoded = await this.peerContentNode(hash)
      if (encoded === null) continue
      bytes += encoded.byteLength
      if (bytes > maxBytes) return null
      nodes.push({ hash, encoded, partition: 'public' })
    }
    return { checkpoint, keys: wholeKeys(checkpoint.votes.map(vote => vote.head.by), this.keyOf), nodes }
  }

  /** Keys that came along with something not checked yet, such as a root: at hand for a while (`LogKeys.pass`). */
  passKeys(keys: readonly WholeKey[]): void { for (const [, key] of keys) this.keys.pass(key) }

  /** Fetch what goes along with a checkpoint of the service and isn't here, all in one go: the service named it. What can't be had now is loaded when it is needed. */
  async fetchCheckpointParts({ first = [], programs = [] }: CheckpointParts): Promise<void> {
    const hashes = [...first, ...programs]
    if (hashes.length > 0) await this.fetchContent(hashes, undefined, { links: false, isPublic: true }).catch(() => { perfCount('session.checkpoint.parts-missing') })
  }

  /** This build's standard programs, interpreter, and heavy builtins: it needs none of them from anybody. That list tells only which build asks. */
  #standardHere(): string[] {
    if (this.#modulePrograms?.options.cas === undefined) return []
    const own = [...STANDARD_BY_HASH.keys(), parseCasRef(QUICKJS_INTERPRETER_REF), parseCasRef(SQLITE_BUILTIN_REF)]
    return [...new Set(own.map(hash => hash.slice(0, HAS_DIGITS)))]
  }

  /** Put those of `hashes` that are standard programs of this build into the store; skip this build's own interpreter and heavy builtins; gives back the others. */
  async takeStandardPrograms(hashes: readonly string[]): Promise<readonly string[]> {
    const cas = this.#modulePrograms?.options.cas
    const ownBinaries = new Set([parseCasRef(QUICKJS_INTERPRETER_REF), parseCasRef(SQLITE_BUILTIN_REF)])
    const names = cas === undefined ? [] : hashes.flatMap(hash => STANDARD_BY_HASH.get(hash) ?? [])
    if (names.length > 0) {
      const here = await cas!.getRawMany(names.map(name => ({ hash: parseCasRef(STANDARD_PROGRAMS[name]!.ref), partition: 'public' })))
      const lacked = names.filter((_, i) => here[i] === null)
      if (lacked.length > 0) await seedStandardModules(cas!, lacked)
    }
    return hashes.filter(hash => !STANDARD_BY_HASH.has(hash) && !ownBinaries.has(hash))
  }

  /** Content that came along with checkpoints, from the service or a peer: each node is stored only if it hashes to its name. */
  async takeCheckpointContent(nodes: readonly TransferredCasNode[]): Promise<void> {
    this.#assertOpen()
    const cas = this.#modulePrograms?.options.cas
    if (cas === undefined || nodes.length === 0) return
    const plain = await plainCasTransferBodies(nodes.map(n => ({ hash: n.hash, body: n.encoded })), cas.maxChunkBytes + 65_536)
    await cas.putManyVerified(nodes.map((n, i) => ({ hash: n.hash, bytes: plain[i]!, partition: 'public' as const })))
  }

  /** This device's copy of a program body: inline in its registry entry, in its own CAS, or the interpreter/builtin it was built with (never fetched from the log). */
  async #heldProgramBody(ref: string): Promise<Uint8Array | null> {
    const held = this.#authorityView?.programs.held(ref)
    if (held !== undefined) return held
    const cas = this.#modulePrograms?.options.cas, here = cas === undefined ? null : await readBlobDag(cas, parseCasRef(ref), 'public', { maxBytes: PROGRAM_MAX_BYTES })
    if (here !== null) return here
    if (ref === QUICKJS_INTERPRETER_REF) return (await import('./interpreter-in-log.js')).ownBody()
    if (ref === SQLITE_BUILTIN_REF) return (await import('./builtin-in-log.js')).ownSqliteBody()
    return null
  }

  /** The service holds the interpreter that the genesis names. Kept over a restart, so a device asks once. */
  #interpreterThere = false
  #carried = false
  /** The service holds this build's heavy builtins (`chronolog:sqlite`). Kept over a restart, so a device asks once. */
  #builtinsThere = false
  #carriedBuiltins = false
  #carryingBuiltins = false

  /** Whether this device should see to it that the log has the interpreter its genesis names (`carryInterpreter`). */
  get owesInterpreter(): boolean {
    return !this.#interpreterThere && !this.#carried && this.#genesis.interpreter === QUICKJS_INTERPRETER_REF && this.host !== null && this.#mayWriteIn()
  }

  /** Whether this device may need to carry this build's `chronolog:sqlite` builtin into the log (`carryBuiltins`). */
  get owesBuiltins(): boolean {
    return !this.#builtinsThere && !this.#carriedBuiltins && this.#genesis.builtins[DEFAULT_SQLITE_BUILTIN] === SQLITE_BUILTIN_REF && this.host !== null && this.#mayWriteIn()
  }

  /**
   * Put the interpreter that the genesis names into the log, where it is the one this device was built with and the service lacks it: so that a
   * device built with another one can run the log. Whoever made the log does it, or the next who may write if that device was closed too early.
   * Nothing waits for it. It is asked once and noted; one that fails is tried again when the log is next opened.
   */
  async carryInterpreter(): Promise<void> {
    if (!this.owesInterpreter || this.#savesData() || this.foregroundBusy || this.#pendingOutbox.length > 0) return
    this.#carried = true
    await this.#whileOpen(async () => {
      const host = this.host!, [{ carryBody }, { ownBody }] = await Promise.all([import('./body-in-log.js'), import('./interpreter-in-log.js')])
      if (!await carryBody(this.#genesis.interpreter, ownBody, this.#contentProbe(host), (cas, hashes, root) => this.#requested(() => this.#putNodes(cas, host, hashes, [root])))) return
      this.#at.holds.add(parseCasRef(this.#genesis.interpreter))
      this.#interpreterThere = true
      this.#store?.putInterpreterThere(true)
    })
  }

  /**
   * Carry this build's `chronolog:sqlite` builtin into the log lazily once a bound program uses
   * `chronolog:sqlite` (or when `force` is true), so non-SQL pages never download or upload SQLite,
   * while SQL pages carry their exact SQLite wasm + shim for future/divergent builds.
   */
  async carryBuiltins(options?: { readonly getWasmBytes?: () => Promise<Uint8Array | null>; readonly force?: boolean }): Promise<void> {
    if (!this.owesBuiltins || this.#carryingBuiltins || this.#savesData() || this.foregroundBusy || this.#pendingOutbox.length > 0) return
    if (options?.force !== true) {
      const cas = this.#modulePrograms?.options.cas
      const bindings = this.#authorityView?.latest().registers.bindings
      if (cas === undefined || bindings === undefined || bindings.size === 0) return
      const { moduleBuiltins } = await import('@chronolog/materializer/builtin-need')
      let usesSqlite = false
      for (const b of bindings.values()) {
        if (b.interpreterRef === BATCH_INTERPRETER_REF) continue
        const sqliteRef = b.builtins['chronolog:sqlite']
        if (sqliteRef !== undefined && sqliteRef !== SQLITE_BUILTIN_REF) continue
        const need = await moduleBuiltins(cas, b.module, b.imports, ['chronolog:sqlite'])
        if (need.builtins.has('chronolog:sqlite')) { usesSqlite = true; break }
      }
      if (!usesSqlite) return
    }
    this.#carryingBuiltins = true
    try {
      await this.#whileOpen(async () => {
        const host = this.host!, [{ carryBody }, { ownSqliteBody }] = await Promise.all([import('./body-in-log.js'), import('./builtin-in-log.js')])
        const getBody = async (): Promise<Uint8Array | null> => {
          const raw = options?.getWasmBytes !== undefined ? await options.getWasmBytes() : undefined
          return ownSqliteBody(raw)
        }
        if (!await carryBody(SQLITE_BUILTIN_REF, getBody, this.#contentProbe(host), (cas, hashes, root) => this.#requested(() => this.#putNodes(cas, host, hashes, [root])))) return
        this.#carriedBuiltins = true
        this.#at.holds.add(parseCasRef(SQLITE_BUILTIN_REF))
        this.#builtinsThere = true
        this.#store?.putBuiltinsThere(true)
      })
    } finally {
      this.#carryingBuiltins = false
    }
  }

  /**
   * A program body for a peer that asked for it: only one this log's registry names (any entry, at
   * any position) and this device holds itself, so a peer link is never a relay for other content.
   */
  async peerProgramBody(ref: string): Promise<Uint8Array | null> {
    return this.#registryNames(ref) ? this.#heldProgramBody(ref) : null
  }

  /** Whether an entry of the log's registry, at any position, names `ref` (as a program of `kind`). */
  #registryNames(ref: string, kind?: RegistryKind): boolean {
    const registry = this.#authorityView?.latest().registers.registry, standard = [...STANDARD_REGISTRY.values(), ...SEQUENCE_REGISTRY.values()]
    return [...(registry?.values() ?? []), standard].some(segments => segments.some(s => s.ref === ref && (kind === undefined || s.registry === kind)))
  }

  /** Put the interpreter `ref` where reducers read it, which is this device's CAS. One that can't be had stays missing, and what needs it waits. */
  async #interpreterHere(ref: string): Promise<void> {
    const inline = this.#authorityView?.programs.held(ref) !== undefined, cas = this.#modulePrograms?.options.cas
    const body = await this.#loadProgramBody(ref).catch(() => null)
    if (inline && body !== null && cas !== undefined) await putBlobDag(cas, body, 'public')
  }

  /** Program bodies being fetched, so concurrent loads of one ref share a fetch. */
  readonly #bodyFetches = new Map<string, Promise<Uint8Array>>()

  /**
   * A program body a registry entry names (§4): inline in its entry or in this device's CAS, else
   * from every linked peer and, as a fallback source, the host, all asked at once: the first body
   * that hashes to the ref wins and the other asks are cancelled. A won body is kept in this
   * device's CAS (content-addressed, so later segments read it there and this device serves it on
   * from its own copy). When every source answered none or timed out (one timeout, however many
   * peers): `FINALITY_PROGRAM_UNAVAILABLE`, never a wait for a peer to appear. The runtime checks
   * the bytes against the ref again before it runs them.
   */
  #loadProgramBody(ref: string): Promise<Uint8Array> {
    let pending = this.#bodyFetches.get(ref)
    if (pending === undefined) {
      pending = this.#fetchProgramBody(ref).finally(() => this.#bodyFetches.delete(ref))
      this.#bodyFetches.set(ref, pending)
    }
    return pending
  }

  async #fetchProgramBody(ref: string): Promise<Uint8Array> {
    const held = await this.#heldProgramBody(ref)
    if (held !== null) return held
    const cas = this.#modulePrograms?.options.cas
    const hash = parseCasRef(ref)
    const cancel = new AbortController()
    const sources: Promise<Uint8Array | null>[] = [...this.#bodyPeers].map(peer => peer.fetchBody(ref, { signal: cancel.signal }))
    if (cas !== undefined) {
      sources.push(this.#fetchContentInto(cas, [hash], { isPublic: true }).then(() => readBlobDag(cas, hash, 'public', { maxBytes: PROGRAM_MAX_BYTES })).catch(() => null))
    }
    const bytes = await new Promise<Uint8Array | null>(resolve => {
      let open = sources.length
      if (open === 0) resolve(null)
      for (const source of sources) {
        void source.then(b => {
          if (b !== null && programRef(b) === ref) resolve(b)
          else if (--open === 0) resolve(null)
        }, () => { if (--open === 0) resolve(null) })
      }
    })
    cancel.abort()
    if (bytes === null) throw new Error(`FINALITY_PROGRAM_UNAVAILABLE: ${ref}`)
    if (cas !== undefined) await putBlobDag(cas, bytes, 'public')
    return bytes
  }

  /** The registry entry that a name has for `domain` at a position, as this replica's authority view folds it. */
  #registryOf(domain: string): ResolveRegistry { return (name, position) => {
    const view = this.#authorityView
    // A genesis segment starts before any position: the genesis seeds the registry at its own
    return view === null ? undefined : registryAt(view.latest().registers, name, Math.max(position, GENESIS_POSITION), placeOfDomain(domain))
  } }

  /** The binding segments of `domain` (`followSettings`; the genesis seeds the first). */
  #finalityBindings(domain: string): readonly FinalitySegment[] {
    const segments = this.#authorityView?.latest().registers.domainFinality?.get(domain)
    if (segments !== undefined && segments.length > 0) return segments
    const binding = this.#specOf(domain)?.finality
    return binding === undefined ? [] : [{ from: Number.NEGATIVE_INFINITY, verifier: binding, by: { step: NO_STEP } }]
  }

  /** The decision record of `domain`: per binding segment its cut, decided ids and binding, and the verifier state roots. */
  finalityRecord(name = ROOT_TOPIC): DomainDecisionRecord & { readonly stateRoots: readonly (string | null)[] } {
    const domain = this.domainOf(name)
    const record = this.#verifiers.record(domain)
    return { ...record, stateRoots: record.segments.map((_, i) => this.#verifiers.runtime.verifierState(domain, i)?.root ?? null) }
  }

  /**
   * The finality policy in force for `domain`: its latest binding in the rules (the
   * genesis seeds it). Step 3 judges evidence by each segment's own binding instead.
   */
  #settlement(domain: string): ResolvedSettlement | null {
    const binding = this.#finalityNow(domain)
    return binding === undefined ? null : settlementOf(binding)
  }

  #finalityNow(domain: string): VerifierBinding | undefined {
    return this.#authorityView?.finalityAt(domain, Number.MAX_SAFE_INTEGER) ?? this.#specOf(domain)?.finality
  }

  /** The sequence policy in force for `domain` by its latest binding; null in authored order. */
  #sequencePolicy(domain: string): SequencePolicy | null {
    const policy = this.#finalityBindings(domain).at(-1)?.verifier.policy
    return isSequencePolicy(policy) ? policy : null
  }

  /** Most fuel one fact may spend folding in the domain of `name` now (`TopicSettings.limits`). */
  factFuel(name: string = ROOT_TOPIC): number { return this.#factFuel(this.domainOf(name), this.#authorityView?.latest().registers) }
  #factFuel(domain: string, rules: Pick<AuthorityRegisters, 'domains'> | undefined): number { return fuelOf(rules?.domains.get(domain)?.limits ?? this.#specOf(domain)?.limits) }

  /** A domain as it began: who reads it, and whether it has an order of its own, stays. */
  #specOf(domain: string): DomainRecord | undefined { return this.#domainSpecs.get(domain) ?? this.#authorityView?.latest().registers.began.get(domain) ?? domainsOf(this.#genesis).get(domain) }

  /** Whether an entry dated `t` is past this device's clock plus the domain's skew (held until due). */
  #isFuture(domain: string, t: number): boolean {
    return t > this.#now() + this.#maxFutureSkew(domain)
  }

  #maxFutureSkew(domain: string): number { return (this.#sequencePolicy(domain) ?? this.#settlement(domain))?.maxFutureSkewMs ?? DEFAULT_SETTLEMENT.maxFutureSkewMs }

  /**
   * Take entries of a domain of the log, each checked whoever gave it. Those of this device's own store were checked before
   * they were kept: whoever can write there can replace the keys, cursors and entries in it anyway. `stopped`: the service
   * lacks what one of them says and this device can't go on without it (`prunedBehind`); those before it are taken.
   */
  async #takeEntries(domain: string, given: readonly (StoredLogEntry | IncomingEntry)[], source: EntrySource, options: TakeOptions = {}): Promise<TakenEntries & { readonly stopped: boolean }> {
    const whole: IncomingEntry[] = []
    let stopped = false
    for (const one of given) {
      if (one.entry !== undefined) { whole.push(one); continue }
      if (this.#goesWithout(domain, one as StoredLogEntry)) continue
      // No service drops these: nothing is judged without them
      if (domain === AUTHORITY_DOMAIN) throw new Error('AUTHORITY_ENTRY_WITHOUT_BODY')
      this.#at.prunedBehind.add(domain)
      // Who can't open the domain shows no state that lacks it, and votes on what comes after
      if (this.#blindOn(domain)) continue
      stopped = true
      break
    }
    const taken = await this.#entries.take(domain, whole, source, options)
    if (this.#specOf(domain) === undefined) { for (const [, key] of options.keys ?? []) this.keys.pass(key); this.#askForRules(domain) }
    this.#askForMissingKeys()
    // It checks all of this itself before it keeps an entry
    if (source === 'service' && taken.rejected > taken.broken) throw new Error('LOG_ENTRY_INVALID')
    // It takes none whose content it lacks: so it says that it holds that content (`#contentHere`)
    if (source === 'service' && (this.#votingPolicy(domain) !== null || this.#sequencePolicy(domain) !== null)) {
      this.#declaredContent.lieAt(this.#servicePlace, domain, taken.accepted.flatMap(copy => this.#entries.entry(domain, copy)?.id ?? []))
    }
    return { ...taken, stopped }
  }

  readonly #rulesAskedFor = new Set<string>()
  /** Entries of `domain` came, and the rules held here name no such domain: they wait, and the service is asked for the rules once. */
  #askForRules(domain: string): void {
    if (this.#rulesAskedFor.has(domain) || this.host === null || !this.#online) return
    if (this.#rulesAskedFor.size >= MOST_RULES_ASKED) this.#rulesAskedFor.clear()
    this.#rulesAskedFor.add(domain)
    void this.#refreshAuthority().catch(() => undefined)
  }

  async #takeVotes(domain: string, votes: readonly (StoredLogEntry | IncomingEntry)[], source: EntrySource, options: TakeOptions): Promise<TakenEntries> {
    const taken = await this.#entries.take(votesDomain(domain), votes, source, options)
    this.#askForMissingKeys()
    if (domain === AUTHORITY_DOMAIN && taken.added.length > 0) this.#historyCame()
    return taken
  }

  /** More of the authority's history, or of the votes on it, came by itself. What waits for it (`#lacksHistory`) may go on now. */
  #historyCame(): void {
    if ((this.#authorityView?.pastEntries().length ?? 0) === 0 || this.#authorityHistory !== null || [...this.#domainSpecs.keys()].every(domain => this.#lacksHistory(domain) === null)) return
    this.#historySeen.undecidedAtMs = Number.NEGATIVE_INFINITY
    void this.#loadAuthorityHistory().catch(() => undefined)
  }

  /** Whether this device needs none of what an entry says that the service has no body of: it was withdrawn or hidden, or a checkpoint stands for it. */
  #goesWithout(domain: string, { id, copy, at }: StoredLogEntry): boolean {
    if (this.holdsTag(noticeTag(this.logId, domain, copy)) || this.#authorityView?.withdrawn(domain, id) === true) return true
    const hidden = this.#authorityView?.hidden(domain, id)
    if (hidden !== undefined) return this.#baseCovers(domain, hidden)
    const base = this.#checkpointBases.get(domain)
    return base !== undefined && at <= base.throughMs
  }

  /** The authority goes on with entries just held; those before its checkpoint are kept towards its history. */
  async #authorityTook(copies: readonly string[]): Promise<void> {
    const view = this.#ensureAuthorityView(), behind = ({ id, head: { at } }: LogEntry): boolean => view.behindBase({ id, at })
    const mine = (copy: string): MadeHere | undefined => this.#entries.row(AUTHORITY_DOMAIN, copy)?.mine
    // One that was refused before anybody had it is no entry of the log
    const all = copies.filter(copy => mine(copy)?.refused === undefined || mine(copy)?.given === true).flatMap(copy => this.#entries.entry(AUTHORITY_DOMAIN, copy) ?? []), entries = all.filter(e => !behind(e))
    if (entries.length < all.length) { view.keepPast(all.filter(behind)); this.#historyCame() }
    if (entries.length === 0) return
    const oldest = entries.reduce((t, e) => view.has(e.id) ? t : Math.min(t, view.positionOf(e)), Infinity)
    const finalThrough = this.#decisions.get(AUTHORITY_DOMAIN)?.finalThroughMs ?? null
    let added: number
    try {
      await this.#readyFor(entries)
      added = view.ingest(entries)
    } catch (err) {
      // Not folded, so not held: they are new when they come again
      for (const { id } of entries) this.#entries.drop(AUTHORITY_DOMAIN, id)
      throw err
    }
    this.#heedDomains()
    // In the same step: this device's own new epoch is never seen without its key
    this.#settleStartedKeys()
    if (added === 0) return
    // An entry sorting inside what the settled folds used: they are folded again
    if (finalThrough === null || oldest <= finalThrough) this.#settledEngines.clear()
    this.#onBindings?.()
    await this.#applyNewBindings()
  }

  /** Ask whoever may have them for the keys that held entries wait for. */
  #askForMissingKeys(): void {
    const missing = this.#entries.keysMissing(), asks = missing.length === 0 ? [] : [this.wantKeys(missing)]
    if (this.#hidesAuthors()) {
      // Of a member that never signed anything the service has none: it is asked again once something here waits for a key
      const members = this.keys.lacks(this.#authorityView!.latest().registers.devices.keys()).filter(id => !this.#keysWanted.has(id) && (missing.length > 0 || !this.#keysAskedThere.has(id)))
      if (members.length > 0) asks.push(this.#askServiceForKeys(members))
    }
    if (asks.length > 0) this.#keysComing = Promise.all([this.#keysComing, ...asks]).then(() => undefined, () => undefined)
  }
  /** Ends when the service has answered every question for keys so far, and what waited for them is taken up. */
  #keysComing: Promise<void> = Promise.resolve()

  /** A key came, the authority went on, or time did: what waited for it is taken up. Folds what it changed; `ask`: the service too, for the groups' keys. */
  async #lookAgain(ask = false): Promise<string[]> {
    const more = [...await this.#entries.lookAgain(ask)].filter(domain => votedOn(domain) === null)
    await this.#refoldVoted(...more)
    if (more.length > 0) this.#notifyChange(more)
    return more
  }

  readonly #computePool: ComputeRunner | null

  /**
   * Check these signatures on the compute pool's workers first (`prewarmSignatures`): the checks
   * that follow find the receipts. Without a pool, or before its workers run, nothing happens.
   */
  async #prewarm(checks: readonly SignatureCheck[], priority: ComputePriority): Promise<void> {
    if (this.#computePool === null || checks.length === 0) return
    try { await prewarmSignatures(this.#computePool, checks, priority) } catch { /* every signature is still checked here */ }
  }

  #handIn(domain: string, copy: string, entry: Uint8Array): void {
    const on = votedOn(domain) ?? domain, own = this.#at.handedIn.get(on) ?? new Map<string, Uint8Array>()
    this.#at.handedIn.set(on, own.set(copy, entry))
  }

  /**
   * Give the service what was signed, each key only where it isn't there yet as far as this device knows. Of an entry whose signers' keys
   * it lacks after all, after a restore from an older copy for example, it says so, and that one goes again with them.
   * The same for content that an entry declares: what the service names as missing is sent, and the entry again.
   */
  async #giveSigned<R extends { readonly ok: boolean; readonly code?: unknown; readonly missing?: readonly string[]; readonly reason?: string }>(items: readonly GivenEntry[], send: (items: readonly GivenEntry[], again: boolean) => Promise<readonly R[]>): Promise<readonly R[]> {
    const given = items.map(item => this.#withoutKnown(item)), results = [...await send(given, false)]
    const again = [...results.keys()].filter(i => { const res = results[i]!; return !res.ok && res.code === 'KEY_NEEDED' && given[i]!.keys.length < items[i]!.keys.length })
    if (again.length > 0) {
      for (const i of again) for (const key of items[i]!.keys) this.#at.keys.delete(idOfKey(key)!)
      for (const [j, res] of (await send(again.map(i => items[i]!), true)).entries()) results[again[j]!] = res
    }
    const giveContent = async (of: readonly number[]): Promise<void> => {
      const cas = this.#modulePrograms?.options.cas
      for (let named: NamedContent | null = null; ;) {
        const refused = of.filter(i => { const res = results[i]!; return !res.ok && res.code === 'CONTENT_UNAVAILABLE' })
        if (refused.length === 0) return
        named ??= cas === undefined ? null : await this.#named(cas, refused.flatMap(i => contentOf({ label: 'public', entry: given[i]!.entry })))
        const over = named === null ? { why: 'this device keeps no content' } : await this.#giveNamed(named, [...new Set(refused.flatMap(i => results[i]!.missing ?? []))])
        // One that can't be helped takes no other with it
        if (over !== null && refused.length > 1) { for (const i of refused) await giveContent([i]); return }
        if (over !== null) { const i = refused[0]!, res = results[i]!, { why, ...more } = over; results[i] = { ...res, ...more, reason: `${res.reason ?? ''}; ${why}` }; return }
        for (const [j, res] of (await send(refused.map(i => this.#withoutKnown(items[i]!)), true)).entries()) results[refused[j]!] = res
      }
    }
    await giveContent([...results.keys()])
    for (const [i, res] of results.entries()) if (res.ok) this.#noteThere(items[i]!)
    return results
  }

  /** `given` without the keys the service has, as far as this device knows. */
  #withoutKnown<G extends GivenEntry>(given: G): G {
    return { ...given, keys: given.keys.filter(key => !this.#at.keys.has(idOfKey(key)!)) }
  }

  /** The service took an entry with these keys. It answers without them, so one that came from here, such as a keyring's, is kept now. */
  #noteThere({ keys }: GivenEntry): void {
    this.passKeys(keys)
    for (const key of keys) this.#at.keys.add(idOfKey(key)!)
  }

  /** Hand entries to the service. */
  async #submitEntries(domain: string, items: readonly SubmittedEntry[], { content, ...more }: Omit<SubmitEntriesParams, 'domain' | 'items'> = {}): Promise<readonly SubmitEntryResult[]> {
    let sentMs = this.#now()
    const wants: string[] = []
    this.#tellDeadlines(domain)
    const results = await this.#giveSigned(items, (some, again) => {
      sentMs = this.#now()
      return this.#withHostClock(() => this.host!.submitEntries(this.logId, { domain, items: some, ...more, ...(content !== undefined && !again ? { content } : {}) }))
    })
    for (const [i, res] of results.entries()) if (res.ok) {
      this.#handIn(domain, res.entry.copy, items[i]!.entry)
      if (res.entry.wants !== undefined) wants.push(...res.entry.wants)
      this.#askNowThere(domain, res.entry.copy)
      this.noteSent([res.entry.copy], sentMs)
      if (res.clock !== undefined) this.noteVoterClock(res.clock.by ?? null, res.entry.copy, res.clock.at)
    }
    if (wants.length > 0) await this.#giveWanted(votedOn(domain)!, wants)
    return results
  }

  /** The service has an entry now: where somebody waits for its time to be closed, it is asked (`askClosing`). */
  #askNowThere(domain: string, copy: string): void {
    const asked = this.#asksWaiting.get(copy), at = asked === undefined ? undefined : this.#entries.known.get(domain)?.get(asked)?.head.at
    if (this.#asksWaiting.delete(copy) && at != null) this.#askThrough(domain, asked!, at)
  }

  /** One page of `domain` from the service, after these cursors. What this device handed in itself comes back as a row alone, and gets its bytes here. */
  async #pull(domain: string, from: Pick<ServiceCursor, 'entries' | 'votes'>): Promise<PullAfterResponse> {
    const own = this.#at.handedIn.get(domain), have = [...own?.keys() ?? []].slice(0, PULL_HAVE_MAX)
    const page = await this.#withHostClock(() => this.host!.pullAfter(this.logId, domain, from.entries, { limit: this.#piece === null ? PULL_PAGE_ENTRIES : OWN_READING_ENTRIES, votesAfter: from.votes, ...(have.length > 0 ? { have } : {}), ...this.#reader(domain) }))
    return this.#withOwn(domain, page, have)
  }

  /** `page` with the bytes of the entries this device handed in. `asked`: the pull went to the end with these, so whatever of them didn't come lies before it. */
  #withOwn(domain: string, page: PullAfterResponse, asked: readonly string[]): PullAfterResponse {
    const own = this.#at.handedIn.get(domain)
    if (own === undefined) return page
    const whole = (rows: readonly StoredLogEntry[]) => rows.map(row => {
      const entry = own.get(row.copy)
      own.delete(row.copy)
      if (row.entry !== undefined || row.pruned !== undefined || entry === undefined) return row
      return { ...row, entry }
    })
    const filled = { ...page, entries: whole(page.entries), votes: whole(page.votes) }
    if (!page.more) for (const copy of asked) own.delete(copy)
    if (own.size === 0) this.#at.handedIn.delete(domain)
    return filled
  }

  /** The service may have something of these domains that this device hasn't; without `domains`, of any. */
  mayLack(domains?: Iterable<string>): void {
    if (domains === undefined) { this.#at.atEnd.clear(); this.#at.unsure = true }
    else for (const domain of domains) this.#at.atEnd.delete(domain)
  }

  /** Where nothing says which domains have something new at the service (`mayLack`), ask it, in one request for all that this device read there before and hasn't just asked for. */
  async #askNews(): Promise<void> {
    const at = this.#at, host = this.host
    // Again where it can't tell once more by the time of the answer, as when its stream has just opened. Whether a service still has the log only
    // from a copy each pull says
    while (at.unsure && host !== null && at.restored === null) {
      at.unsure = false
      const reached: Record<string, DomainReached> = {}
      let read: string | undefined
      for (const [domain, entries] of at.cursors) {
        const tip = at.tips.get(domain)
        // Where this device handed something in there is something past its cursor: that is read without asking
        if (at.atEnd.has(domain) || at.handedIn.has(domain) || this.#heldForCheckpoint.has(domain) || (tip === undefined && this.#laneSegments(domain) !== null)) continue
        reached[domain] = { entries, votes: at.voteCursors.get(domain) ?? '', ...(tip == null ? {} : { head: tip.head }) }
        if (this.#reader(domain).reader !== undefined) read = domain
        // What is said of it from here on counts, the answer may be older
        at.atEnd.add(domain)
      }
      if (Object.keys(reached).length === 0) return
      // Without an answer each domain is asked, and says why
      try { for (const domain of await this.#withHostClock(() => host.newsSince(this.logId, reached, read === undefined ? {} : this.#reader(read)))) at.atEnd.delete(domain) } catch (error) {
        throwHostFault(error)
        at.atEnd.clear()
      }
    }
  }

  /** Pull one domain's new entries and votes from the service, then fold. `told`: it is asked only if it may have any (`syncWithHost`). */
  async #pullDomain(domain: string, initialPage?: PullAfterResponse, told = false): Promise<number> {
    // Held for its checkpoint: the next boot reads it, from the checkpoint (`holdForCheckpoint`)
    if (this.#heldForCheckpoint.has(domain)) return 0
    // An entry here waits for the group's key: ask for it, in case somebody sealed it to this device since
    if (this.#entries.unread(domain) !== undefined) await this.#lookAgain(true)
    let cursor: string = this.#at.cursors.get(domain) ?? ''
    let votesAfter = this.#at.voteCursors.get(domain) ?? ''
    let added = 0, atEnd = false
    const asks = !told || !this.#at.atEnd.has(domain)
    // What is said of it from here on counts, the answer may be older
    this.#at.atEnd.add(domain)
    if (asks) try { for (;;) {
      const response = initialPage ?? await this.#pull(domain, { entries: cursor, votes: votesAfter })
      initialPage = undefined
      checkPullProgress(response, cursor, votesAfter)
      this.#at.restored = response.restored ?? null
      if (response.since !== undefined && !this.#reaches(domain, response.since) && !this.#blindOn(domain)) break
      const page = await this.#takeEntries(domain, response.entries, 'service', { keys: response.keys })
      perfCount('session.pull.pages')
      perfCount('session.pull.entries', response.entries.length)
      added += page.added.length
      // After the entries: the authority's name who signs
      await this.#takeVotes(domain, response.votes, 'service', { keys: response.keys })
      votesAfter = response.nextVotes
      this.#at.voteCursors.set(domain, votesAfter)
      if (page.stopped) break
      cursor = response.next
      this.#at.cursors.set(domain, cursor)
      this.#store?.putServiceCursor(domain, { entries: cursor, votes: votesAfter, ...this.#otherHost })
      if (response.wants !== undefined) await this.#giveWanted(domain, response.wants)
      if (!response.more) { atEnd = true; break }
      if (this.#piece !== null) {
        // The own reading goes on from here next time
        await this.#rebuildDomainEngine(domain)
        await this.#saveFoldsWhole()
        if (this.#store !== null && --this.#piece.pages <= 0) return added
      }
    } } finally { if (!atEnd) this.#at.atEnd.delete(domain) }
    await this.#askListed(domain)
    // Any change of the rules can name the last votes of a domain; votes that came can only name more of their own
    await this.#askNamed(domain === AUTHORITY_DOMAIN ? this.#allDomains() : [domain])
    this.#at.pulledVotes = true
    this.#votesMoved.delete(domain)
    this.#rereading.delete(domain)
    await this.#keysComing
    if (domain !== AUTHORITY_DOMAIN) {
      await this.#rebuildDomainEngine(domain, 'others')
      if (asks) await this.#pullCertificates(domain)
    }
    return added
  }

  /** The dates of copies that don't show them, in domains that started from a signed state. */
  readonly #hiddenDates = new Map<string, Map<string, number>>()
  /** The copies asked for by `#askListed`, by domain. */
  readonly #askedListed = new Map<string, Set<string>>()

  /**
   * In a domain that started from a signed state votes may list copies with a hidden date that came before it, and that no page
   * brings any more. Only the entry shows its date: settled there, or still to be decided. Without it, it would hold back the cut.
   */
  async #askListed(domain: string): Promise<void> {
    const book = this.#votes.held(domain)
    if (book === undefined || !this.#checkpointBases.has(domain)) return
    const asked = this.#askedListed.get(domain) ?? new Set<string>(), here = new Set([...this.#entries.known.get(domain)?.keys() ?? []].flatMap(id => this.#copiesOf(domain, [id])))
    const names = [...book.listed()].flatMap(([copy, times]) => (times.has(null) && !here.has(copy) && !asked.has(copy) ? [copy] : []))
    if (names.length === 0) return
    const { entries, keys } = await entriesNamed(this.#reconcileAccess, domain, names)
    await this.#takeEntries(domain, entries.filter(e => e.entry !== undefined), 'service', { keys })
    for (const copy of names) asked.add(copy)
    this.#askedListed.set(domain, asked)
  }

  /** Ask the service for votes that a step named and this device lacks: as long as one is missing nothing after them is final here (`#decideEnds`). */
  async #askNamed(domains: readonly string[]): Promise<void> {
    for (const domain of domains) for (const { throughMs, votes } of endsIn(this.#finalityBindings(domain))) {
      if (throughMs <= (this.#checkpointBases.get(domain)?.throughMs ?? Number.NEGATIVE_INFINITY)) continue
      const asked = new Set<string>()
      for (;;) {
        const said = this.#saidBy(domain, votes), names = said === 'invalid' || said instanceof VoteBook ? [] : said.missing.filter(id => !asked.has(id))
        if (names.length === 0) break
        for (const id of names) asked.add(id)
        const { entries, keys } = await entriesNamed(this.#reconcileAccess, votesDomain(domain), names)
        await this.#takeVotes(domain, entries, 'service', { keys })
      }
    }
  }

  /** The entries and votes a boot answer carried for `domain` and where they end: the pull goes on from there. */
  async #takeBootDelta(domain: string, response: BootResponse, from: 'cursor' | LogCheckpoint | null): Promise<void> {
    // Past a checkpoint only from that checkpoint's installed state, or where all up to its cut is final here: one refused, or another state at the same cut, never moves the cursor
    if (from !== 'cursor' && from !== null && from.throughMs > (this.#at.cursors.has(domain) ? this.finality(domain).finalThroughMs ?? Number.NEGATIVE_INFINITY : Number.NEGATIVE_INFINITY)) {
      const base = this.#publishedBase(domain)
      if (base === undefined || base.stateRoot !== rootNamed(from.votes)?.stateRoot || from.throughMs > base.throughMs) return
    }
    const cursor = response.cursors[domain], votes = response.votes[domain], nextVotes = response.voteCursors[domain]
    const page = await this.#takeEntries(domain, response.deltaEntries[domain] ?? [], 'service', { keys: response.keys })
    // None where the answer went on from this device's cursor: the pull brings them
    if (from !== 'cursor' && votes !== undefined && typeof nextVotes === 'string') {
      await this.#takeVotes(domain, votes, 'service', { keys: response.keys })
      this.#at.voteCursors.set(domain, nextVotes)
    }
    if (page.stopped || typeof cursor !== 'string') return
    this.#at.cursors.set(domain, cursor)
    this.#store?.putServiceCursor(domain, { entries: cursor, votes: this.#at.voteCursors.get(domain) ?? '', ...this.#otherHost })
  }

  /**
   * The `noticeTag` of every copy this device took. One hash and one insert when an entry is first held; a reopened device builds
   * it again as it takes its stored entries. Never shrinks: a tag once held stays held.
   */
  readonly #heldTags = new Set<string>()

  #holdTag(domain: string, copy: string): void {
    this.#heldTags.add(noticeTag(this.logId, domain, copy))
  }

  /**
   * Whether this device took the entry a change notice names by `tag` (`noticeTag`). A member with
   * links that holds every tag a notice names need not sync for it: its links carried them.
   */
  holdsTag(tag: string): boolean {
    return this.#heldTags.has(tag)
  }

  /** Grows with each vote this session took that can change a decision, from any source (the service, a link, a file). */
  get votesTaken(): number { return this.#votes.taken }

  /** Put the state that `ref` names into `engine`. What a topic holds is loaded when somebody asks for it, but for the topics this device always has; if it names none, those that are here already. */
  async #startFrom(engine: DomainFoldEngine, domain: string, ref: StateRef, atMs: number): Promise<void> {
    await perfTimeAsync('checkpoint.import', async () => { engine.start((await this.#states.open(domain, ref)).rows) })
    // Each change until then was tried: what the state still runs is what goes on
    engine.followed = new Map([...this.#bindingsAt(atMs).values()].filter(b => b.domain === domain && takesOver(b)).flatMap(b =>
      {
      const runs = engine.programAt(b.topics[0]!), step = [b, ...[...b.earlier ?? []].reverse()].find(e => e.programHash === runs)
      return b.topics.map(t => [t, { revision: b.revision, refused: step === b ? null : 'unknown', form: step?.follows?.stateSchemaVersion }] as const)
    }))
    if (this.#residentTopics === undefined) await this.#states.loadHere(domain, ref, engine.rows())
    else await engine.hydrateTopics([...this.#residentTopics].filter(topic => engine.hasTopic(topic)))
  }

  /**
   * The engine a domain's settled fold starts from: its checkpoint's state when it booted from
   * one (with the programs its bindings name), else the genesis bindings.
   */
  async #baseEngine(domain: string): Promise<DomainFoldEngine> {
    const engine = this.#freshEngine(domain)
    const cp = this.#checkpointBases.get(domain)
    if (cp === undefined) return engine
    if (this.#authorityView !== null && this.#modulePrograms !== null) {
      for (const b of this.#authorityView.bindings(cp.positionMs).values()) {
        if (b.domain !== domain) continue
        const program = await this.#programFor(b)
        if (!engine.hasProgram(program.hash)) engine.registerProgram(program)
      }
    }
    await this.#startFrom(engine, domain, cp.state!, cp.positionMs)
    await this.#registerStatePrograms(engine, domain)
    return engine
  }

  /**
   * Register the programs an imported state (a checkpoint's, a kept fold's) names that the
   * bindings at its cut no longer do: a template's instance (`proc-tree/<pid>`) keeps the
   * program it was created with after the template is bound again, and a device that kept running
   * still holds that program. Each comes from the binding that named it
   * (`LogAuthorityView.bindingOfProgram`); its module loads on first use, as any program's, so a
   * restore fetches nothing more. A program no binding the authority view holds names stays
   * missing (`TOPIC_PROGRAM_MISSING` when a command reaches its topic).
   */
  async #registerStatePrograms(engine: DomainFoldEngine, domain: string, programs = this.#modulePrograms): Promise<void> {
    const view = this.#authorityView
    if (view === null || programs === null) return
    for (const own of engine.ownTopics().values()) {
      if (engine.hasProgram(own.programHash)) continue
      const binding = bindingOfOwn(own, domain)
      engine.registerProgram(await programs.prepare(binding))
    }
    const hashes = new Set<string>()
    for (const hash of engine.topicPrograms().values()) if (!engine.hasProgram(hash)) hashes.add(hash)
    for (const hash of hashes) {
      const binding = view.bindingOfProgram(domain, hash)
      if (binding === undefined) continue
      if (this.#runOf(binding) === undefined) await this.#opens(binding).catch(() => undefined)
      engine.registerProgram(await programs.prepare(binding))
    }
  }

  /** Judges what an entry brings of other logs (docs/SHOWN.md). Most pages have none, so its code comes with the first such entry (`#readyFor`). */
  #shownCheck: AuthorityCheck | null = null
  readonly #sources: ShownCheck = { take: (...given) => this.#checkSources().take(...given), source: (...said) => this.#checkSources().source(...said), seated: (...given) => this.#checkSources().seated(...given) }
  #checkSources(): ShownCheck {
    if (this.#shownCheck === null) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'SHOWN_CHECK_NOT_LOADED' })
    return this.#shownCheck
  }

  /** What this device itself is about to write of another log. */
  #takeShown(shown: ShownWithKeys | undefined, says: LogEntry['says'] = []): Promise<void> {
    if (shown !== undefined) this.passKeys(shown.keys)
    return this.#readyFor([{ shown: shown?.rows ?? [], says }])
  }

  /** Lazily loaded Plonky3 BLAKE3 STARK verifier (`zk-seat.wasm`), null until an entry carries a `proof: ['zk', ...]` part. */
  #zkRuntime: ZkSeatRuntime | null = null
  /** What each `law_show` (`by: 'proof'`) of the log came to, by `lawProofKey`. All stay: a fold of the rules that lacked one would wait for it, and it can't ask. */
  readonly #lawProofCache = new Map<string, Exclude<LawProofCheckResult, string>>()

  async #ensureLawProofCheck(): Promise<void> {
    if (this.#shownCheck === null) this.#shownCheck = (await import('./shown-check.js')).shownCheck(this.keyOf)
    if (this.#shownCheck.lawProof === undefined) {
      this.#shownCheck = {
        ...this.#shownCheck,
        // A session opened without `modules` (e.g. a host keyring) has no CAS and runs no topic programs;
        // treat proof checks as sealed there so authority folds don't stall on LAW_PROOF_PENDING.
        lawProof: input => this.#lawProofCache.get(lawProofKey(input)) ?? (this.#modulePrograms === null ? 'sealed' : 'pending'),
      }
    }
  }

  /** Before these are folded, onto such registers: the code that judges them is here, which a fold can't wait for. */
  async #readyFor(entries: readonly Pick<LogEntry, 'shown' | 'says'>[], registers?: FoldsOnto): Promise<void> {
    if (this.#laneRuntime === null && (this.#ordersCode !== null || entries.some(setsOrder) || (registers !== undefined && holdsOrder(registers)))) await this.#readyOrders()
    const decides = this.#shownCheck?.decides === undefined && ((registers !== undefined && needsMore(registers)) || entries.some(setsMore))
    const provingLaw = entries.some(needsLawProof)
    if (this.#shownCheck === null && (decides || provingLaw || entries.some(needsSources))) this.#shownCheck = (await import('./shown-check.js')).shownCheck(this.keyOf)
    if (decides) this.#shownCheck = { ...this.#shownCheck!, decides: await import('./authority-decides.js') }
    if (provingLaw) {
      await this.#ensureLawProofCheck()
      const cas = this.#modulePrograms?.options.cas
      if (cas !== undefined) {
        for (const e of entries) {
          for (const s of e.says) {
            if (s.relation !== 'law_show') continue
            const a = readStatement(s.relation, s.value)
            if (a === null || a.relation !== 'law_show' || a.by !== 'proof' || a.from === undefined || a.lawSpec === undefined) continue
            const asked = { program: a.program, law: a.law, lawSpec: a.lawSpec, proof: a.from, ...(a.bound === undefined ? {} : { bound: a.bound }) }, cacheKey = lawProofKey(asked)
            if (this.#lawProofCache.has(cacheKey)) continue
            const { runLawProofCheck } = await import('./law-proof-runner.js')
            const verdict = await runLawProofCheck(
              asked,
              { cas, fetchMissing: (hashes, isPublic) => this.fetchContent(hashes, undefined, { isPublic }).then(() => undefined) },
            )
            // What is missing may be here next time
            if (verdict !== 'pending' && verdict !== 'sealed') this.#lawProofCache.set(cacheKey, verdict)
          }
        }
      }
    }
    if (this.#zkRuntime === null && entries.some(e => e.shown.some(s => isZkShownProof(s.proof)))) {
      this.#zkRuntime = await (await import('@chronolog/zk-seat')).loadZkSeat()
    }
    if (entries.some(e => e.shown.length > 0)) {
      await preloadStateTree()
    }
  }

  /** Memoized dual-blind salt-derived `once` marks keyed by `(domain, receiver, id, head, targetTopic, epochs)`. */
  readonly #privateOutboxMarkCache = new Map<string, readonly Uint8Array[]>()

  /**
   * Compute candidate dual-blind salt-derived `once` marks (`BLAKE3_KEYED(K_TAG, rowSalt || context)`)
   * for a private domain's outbox row `out/<receiver>/<id>` (empty for public domains).
   */
  privateOutboxMarks(
    domain: string,
    receiver: string,
    id: string,
    row: OutboxRow,
    targetTopic: string,
    ownLog: Uint8Array,
  ): readonly Uint8Array[] {
    const epochs = this.#states.epochs(domain)
    if (epochs === null) return []
    const cacheKey = `${domain}\0${receiver}\0${id}\0${bytesToHex(row.head)}\0${targetTopic}\0${epochs.join(',')}`
    const cached = this.#privateOutboxMarkCache.get(cacheKey)
    if (cached !== undefined) return cached
    if (!isStateTreeLoaded()) return []
    const context = outboxPurposeContext(['topic', targetTopic], { log: ownLog, domain, map: ['out', receiver] })
    const out: Uint8Array[] = []
    for (const epoch of epochs) {
      let stateKey: PlaceKey
      try { stateKey = this.#states.key(domain, epoch) } catch { continue }
      const rowKey = deriveMapPlaceKey(stateKey, ['out', receiver, id])
      const t0 = Tree.of({ entry: row.entry, source: row.source, author: row.author, payload: row.payload, ends: row.ends }, [rowKey])
      try {
        const t1 = t0.with([{ path: ['head'], record: row.head }])
        if (t1 instanceof Tree) {
          try {
            const w = t1.prove(['head'])
            const rowSalt = extractPrivatePathSalt(w, [])
            if (rowSalt !== null) out.push(saltOnceMark(rowSalt, context))
          } finally {
            t1.release()
          }
        }
      } finally {
        t0.release()
      }
    }
    if (this.#privateOutboxMarkCache.size >= 1024) {
      this.#privateOutboxMarkCache.delete(this.#privateOutboxMarkCache.keys().next().value!)
    }
    this.#privateOutboxMarkCache.set(cacheKey, out)
    return out
  }

  /**
   * All candidate `OnceMarks` names for an outbox row: 1 standard mark for public domains, or
   * salt-derived `ever/...` dual-blind marks (one per epoch key) for private domains.
   */
  outboxOnceMarkNames(sourceDomain: string, receiverKey: string, row: OutboxRow, targetTopic: string): readonly string[] {
    const logBytes = hexToBytes(this.logId)
    const place = `${this.logId}/${sourceDomain}`
    const priv = this.privateOutboxMarks(sourceDomain, receiverKey, row.id, row, targetTopic, logBytes)
    if (priv.length > 0) return priv.map(mark => markName({ place, mark, ends: null }))
    return [markName({
      place,
      mark: onceMark(['topic', targetTopic], { log: logBytes, domain: sourceDomain, map: ['out', receiverKey], key: row.id }),
      ends: row.ends,
    })]
  }

  /** The log a fold engine belongs to: this log, and its family root once the genesis is held. */
  #introducerMade: TopicIntroducer | null = null
  /** The program of an introduced topic. Its content, and what runs processes, are asked for by its first run. */
  async #ownProgram(binding: BindRegister): Promise<LogProgram> {
    return this.#modulePrograms!.prepare(binding)
  }
  /** Decides about `setReducer`, and makes the programs it names. */
  get #introducer(): TopicIntroducer | null {
    if (this.#introducerMade === null && this.#modulePrograms !== null) this.#introducerMade = { decide: decidesReducer, program: async (own, domain) => await this.#ownProgram(bindingOfOwn(own, domain)) as DomainProgram }
    return this.#introducerMade
  }

  #foldLog(): Parameters<typeof foldEngineOptionsOf>[1] {
    return {
      logId: this.logId,
      shown: this.#sources,
      ...(this.#introducer === null ? {} : { introducer: this.#introducer }),
      familyRootLogId: familyRootOf(this.#genesis),
      privateOutboxMarks: (domain, receiver, id, row, targetTopic, ownLog) => this.privateOutboxMarks(domain, receiver, id, row, targetTopic, ownLog),
    }
  }

  /** An engine with the domain's programs and initial bindings, nothing applied. */
  #freshEngine(domain: string): DomainFoldEngine {
    const spec = this.#domainSpecs.get(domain)!
    const engine = new DomainFoldEngine(foldEngineOptionsOf(spec, this.#foldLog()))
    for (const prog of this.#programs.values()) engine.registerProgram(prog)
    for (const b of this.#initialBindings) {
      if (b.domain === domain) {
        engine.bindInitial(b.topic, b.programHash, b.initialState)
      }
    }
    return engine
  }

  /**
   * Run `fn` alone among this domain's engine changes. A rebuild reads how far the settled engine
   * got, awaits, then records how far it got: two at once (a sibling tab's notice during a host
   * sync) would both apply the same settled entries, and an author applying to an engine a rebuild is
   * about to replace would vanish from view.
   */
  /** `fn` alone in `domain`, for the short steps that start or join its fold: a fold may be going on. */
  #inDomain<T>(domain: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.#domainLocks.get(domain) ?? Promise.resolve()
    const run = prev.then(fn, fn)
    const settledRun = run.then(() => undefined, () => undefined)
    this.#domainLocks.set(domain, settledRun)
    void settledRun.then(() => {
      if (this.#domainLocks.get(domain) === settledRun) this.#domainLocks.delete(domain)
    })
    return run
  }

  readonly #domainLocks = new Map<string, Promise<void>>()

  /**
   * `fn` alone in `domain` with its fold at rest, for what needs the ordered state still (a
   * checkpoint, a final read). It lets writes that come meanwhile go first, a few times: they join
   * the fold going on, which may take long.
   */
  async #withDomainLock<T>(domain: string, fn: () => Promise<T>): Promise<T> {
    for (let tries = 0; ; tries++) {
      const last = tries >= DOMAIN_LOCK_YIELDS
      const got = await this.#inDomain(domain, async () => {
        if (this.#runs.has(domain)) {
          // Its own long run holds up no write of this device: those need the lock
          if (!last || this.#heldByOwn(domain)) return null
          await this.#runs.get(domain)?.over
        }
        return { value: await fn() }
      })
      if (got !== null) return got.value
      await this.#runs.get(domain)?.over
    }
  }

  /**
   * Bring `domain`'s fold to what this device holds: joined to the fold going on, when it can be.
   * Ends with the fold at rest; with `until` `'held'`, once what is held now is folded, though more may join;
   * with `'others'`, sooner still: once nothing is left but writes of this device whose author waits for them, and what rests on those (`#foldedBesideOwn`).
   */
  async #rebuildDomainEngine(domain: string, until: 'rest' | 'held' | 'others' = 'rest', tries = 0): Promise<void> {
    const lacks = this.#lacksHistory(domain)
    if (this.#authorityReplay !== null || lacks === 'fold' || (lacks === 'finality' && !(this.#shows(domain) && (this.#authorityReadFailed || !this.#online)))) {
      try { await this.#coverAuthority([domain]) }
      catch (cause) {
        // This device never had it, and what it holds of it cannot be judged yet: the next pull tries
        // again. Without the finality alone it goes on
        if (this.#lacksHistory(domain) === 'fold') {
          this.#setInterruption(domain, new FoldInterruptedError({ reason: 'host-fault', detail: errorMessage(cause), cause }))
          return
        }
      }
    }
    if (this.#rereading.has(domain)) return
    const got = await this.#inDomain(domain, () => this.#foldHeld(domain))
    if (got !== null) return until === 'held' && got.held !== undefined ? got.held() : until === 'others' ? this.#foldedBesideOwn(domain, got.done) : got.done
    if (tries < DOMAIN_LOCK_YIELDS) {
      // It ends first, and this folds after it: not under the lock, where writes would wait for that
      await this.#makeWay(domain)
      return this.#rebuildDomainEngine(domain, until, tries + 1)
    }
    await this.#withDomainLock(domain, () => this.#rebuildDomainEngineNow(domain))
  }

  // --- Finality (docs/FINALITY.md) ---

  /**
   * Decide the authority domain's entries (to a fixpoint: a refused authority entry leaves the fold,
   * which can change later signer sets), then `domain`'s. Decided entries keep their decision.
   */
  #decide(domain: string): DomainDecisions | null {
    if (domain === AUTHORITY_DOMAIN) return this.#decideAuthority()
    // Each of many domains asks: nothing came since the rules were decided last
    if (this.#rulesDecided !== this.#rulesNow()) this.#decideAuthority()
    if (this.#finalityBindings(domain).length === 0) return null
    if (this.#lacksHistory(domain) !== null) {
      // Nothing past the base is final or refused by an authority of a later time; what was decided before stays
      const undecided: DomainDecisions = this.#decisions.get(domain) ?? { decisions: new Map(), finalThroughMs: this.#checkpointBases.get(domain)?.throughMs ?? null, waitingOn: [] }
      this.#decisions.set(domain, undecided)
      return undecided
    }
    const segments = this.#laneSegments(domain)
    if (segments !== null) return this.#laneRuntime === null ? this.#onceOrdered(domain) : this.#decideLanes(domain, segments)
    const raw = this.#byTopic(domain) ? this.#decideByTopic(domain) : this.#decideRaw(domain)
    if (raw === null) return null
    const out = this.#ratchet(domain, raw)
    this.#decisions.set(domain, out)
    this.#tellWereFinal(domain, out)
    return out
  }

  /** The authority domain's final cut: final through the genesis from the start (no authority entry is dated before it). */
  #authorityFinal(): number {
    return Math.max(this.#decisions.get(AUTHORITY_DOMAIN)?.finalThroughMs ?? Number.NEGATIVE_INFINITY, this.#genesis.createdAtMs - 1)
  }

  /** The vote book's version each later authored-order segment of a lane domain was last seeded from. */
  readonly #segmentSeeds = new Map<string, number>()
  /** The bindings certificates held back were last judged under, by domain. */
  readonly #judgedUnder = new Map<string, string>()

  /** Decide a domain that is or was on the `settled-sequence` lane: its segments in turn, in one record. */
  #decideLanes(domain: string, segments: readonly LaneSegment[]): DomainDecisions {
    const base = this.#checkpointBases.get(domain), ceiling = this.#authorityFinal()
    const held: VerifierHeldFact[] = []
    // What the log withdrew before the domain had an order is no entry for any replica, held or not
    const withdrawn = (id: string) => this.#authorityView?.withdrawn(domain, id, ceiling) === true
    for (const [id, entry] of this.#entries.known.get(domain) ?? []) {
      const t = entry.head.at!
      if ((base === undefined || t > base.throughMs) && !withdrawn(id)) held.push({ id, aliases: this.#entries.outerIds(domain, id), t })
    }
    const inLane = this.#inLane(domain), record = this.#lanes.decide(domain, {
      ...inLane, segments, held, ceiling,
      isVoid: id => inLane.isVoid(id) || withdrawn(id),
      mayGiveUp: batch => this.#settledFor(batch) > 0,
      ...(base !== undefined ? { base } : {}),
      authored: segment => this.#decideRaw(domain, segment),
    })
    this.#judgeWaiting(domain)
    const out = this.#ratchet(domain, record)
    this.#decisions.set(domain, out)
    this.#tellWereFinal(domain, out)
    if (this.#appStates.has(domain)) queueMicrotask(() => { this.#askAppState(domain) })
    this.#sequenceMoved(domain)
    return out
  }

  /** What every order goes by here, that of the rules too. */
  #inLane(domain: string): Pick<LaneInput, 'resolve' | 'isVoid' | 'certifies' | 'genesisMs'> {
    const voided = this.#voidEntries.get(domain)
    return { resolve: this.#registryOf(domain), isVoid: id => voided?.has(id) === true, certifies: policy => this.#seatIn(policy) >= 0, genesisMs: this.#genesis.createdAtMs }
  }
  /** The bindings of every order that `domain` had. */
  #laneBindings(domain: string): readonly SequenceBinding[] { return this.#lanes.bindings(this.#laneSegments(domain) ?? [], this.#registryOf(domain)) }

  /** Members a rotation named since certify what waited for them. */
  #judgeWaiting(domain: string): void {
    if (!this.#lanes.runtime.holdsUnjudged(domain)) return
    const bindings = this.#laneBindings(domain), key = bindings.map(this.#lanes.refOf).join()
    if (this.#judgedUnder.get(domain) === key) return
    this.#judgedUnder.set(domain, key)
    void this.#lanes.runtime.rejudge(domain, bindings).then(kept => {
      for (const c of kept) this.#keepCertificate(c)
      if (kept.length === 0 || this.#closing !== null) return
      this.#emitEvidence([domain])
      return this.#refold([domain])
    }).catch(() => undefined)
  }

  /** Tell who orders `domain` here, or votes on it, to look again. */
  #sequenceMoved(domain: string, why: 'decided' | 'content' = 'decided'): void {
    if (this.#sequenceListeners.size > 0) queueMicrotask(() => {
      for (const listener of [...this.#sequenceListeners]) {
        try { listener(domain, why) } catch { /* A listener's failure is its own */ }
      }
    })
  }

  /**
   * `domain`'s decisions over the entries it holds. `segment`: only that authored-order segment of a domain with others,
   * over the entries dated in it.
   */
  #decideRaw(domain: string, segment?: LaneSegment): DomainDecisions | null {
    // Past a segment's end no vote decides: the binding there is none
    const authorityFinal = this.#authorityFinal(), given: readonly FinalitySegment[] = segment?.bindings ?? this.#finalityBindings(domain)
    // Where a step goes on counts once the step is final
    const begun = given.filter(b => b.goesOn === undefined || b.goesOn.atMs <= authorityFinal), ends = endsIn(begun), those = lasting(begun)
    const bindings = segment === undefined || !Number.isFinite(segment.until) ? those : [...those, { from: segment.until + 1, verifier: NO_VERIFIER, by: { step: NO_STEP } }]
    if (bindings.length === 0) return null
    const view = this.#authorityView
    // The authority is final through the genesis from the start: an authority entry dated before it
    // is refused (`before_genesis`), so no rotation can govern an entry there, and the verifier may
    // refuse an entry dated before the genesis at once, before any authority entry is final
    const facts: HeldFact[] = [], gone: HeldFact[] = []
    const base = this.#checkpointBases.get(domain)
    // Only where the withdrawal is final: one that may still be refused moves no cut
    const taken = view === null || view.latest().registers.withdrawn.size === 0 ? null : view.atTime(authorityFinal).registers
    const elsewhere = new Set(taken === null ? [] : [...factsNamedIn(taken.withdrawn, domain), ...factsNamedIn(taken.withdrawnCopies, domain)])
    for (const [id, entry] of this.#entries.known.get(domain) ?? []) {
      const t = entry.head.at!
      if (base && t <= base.throughMs) continue
      if (elsewhere.has(id)) {
        const copies = this.#copiesOf(domain, [id])
        for (const copy of copies) elsewhere.add(copy)
        gone.push({ id, copies, t })
        continue
      }
      if (segment !== undefined && (t < segment.from || t > segment.until)) continue
      facts.push({ id, copies: this.#copiesOf(domain, [id]), t, whole: this.#origins.has(id) })
    }
    // Listed without their dates, so the list alone doesn't show that these lie behind the base
    if (base) for (const [copy, t] of this.#hiddenDates.get(domain) ?? []) if (t <= base.throughMs) elsewhere.add(copy)
    // What is in such a copy is no entry, for every reader alike: whoever listed it could not know
    for (const copy of this.#voidEntries.get(domain) ?? []) elsewhere.add(copy)
    const book = this.#votes.book(domain)
    // A segment after another lane's has a verifier instance of its own, seeded from the one book
    const instance = segment === undefined || !Number.isFinite(segment.from) ? domain : `${domain}\0${segment.from}`
    const floors = [...(base ? [base.throughMs] : []), ...(segment !== undefined && Number.isFinite(segment.from) ? [segment.from - 1] : [])]
    const segmentsOf = (policy: ResolvedSettlement, there = ends) => view?.signerSegments(policy, floors.length > 0 ? Math.max(...floors) + 1 : Number.NEGATIVE_INFINITY, there) ?? staticSignerSegments(policy)
    const held = [...facts, ...gone]
    // A withdrawn entry has no effect, and a replica that lacks it never gets it; one that nobody can read is none. So their listings hold
    // nothing, at whatever time they name (one it may be sealed under names none): on every replica,
    // whether it holds the entry or not, it counts as decided under each binding
    if (elsewhere.size > 0) {
      const after = Math.max(...floors, this.#genesis.createdAtMs - 1) + 1
      bindings.forEach((b, i) => {
        const t = Math.max(b.from, after)
        if (i + 1 < bindings.length && t >= bindings[i + 1]!.from) return
        for (const id of elsewhere) facts.push({ id, copies: [id], t })
      })
    }
    if (instance !== domain && this.#segmentSeeds.get(instance) !== book.version) {
      this.#forgetDecided(instance)
      this.#segmentSeeds.set(instance, book.version)
    }
    this.#endsMoved(domain, instance, ends)
    const outside = elsewhere.size > 0 ? elsewhere : null, floor = Math.max(...floors)
    const byVotes = (name: string, bindings: readonly FinalitySegment[], book: VoteBook, facts: readonly HeldFact[]) => (settled: Settled | null): DomainDecisions => {
      const over = settled === null ? [] : facts.filter(f => f.t <= settled.throughMs && outside?.has(f.id) !== true), from = Math.max(floor, settled?.throughMs ?? Number.NEGATIVE_INFINITY)
      const result = this.#verifiers.decide(name, {
        resolve: this.#registryOf(domain),
        bindings, isAuthority: false, authorityFinal, held: facts, seed: () => book.evidence(),
        segmentsOf,
        ...(Number.isFinite(from) ? { floor: from } : {}),
        genesisMs: this.#genesis.createdAtMs,
        ...(outside !== null || over.length > 0 ? { excluded: new Set([...outside ?? [], ...over.map(f => f.id)]) } : {}),
      })
      return settled === null ? result : withSettled(result, settled, over)
    }
    const decide = (name: string, bindings: readonly FinalitySegment[], book: VoteBook, facts: readonly HeldFact[], before: Settled | null, said?: VoteBook): DomainDecisions => {
      const votes = byVotes(name, bindings, book, facts), since = (settled: Settled | null) => votes(laterOf(before, settled))
      return (this.#closes(bindings) ? this.#members.for(domain) : null)?.closings.decide(domain, name, since, finalThroughMs => ({
        ...this.#heldForClosings(held, base?.throughMs), votes: book, stretches: this.#stretches(domain, bindings, segmentsOf), signersKnownThrough: authorityFinal, finalThroughMs, withdrawn: copy => elsewhere.has(copy),
      }), said) ?? since(null)
    }
    const over = this.#decideEnds(domain, instance, bindings, ends, floor, segmentsOf, (name, end, said, before) => decide(name, upTo(bindings, end), said, facts.filter(f => f.t <= end.throughMs), before, said))
    const result = over.open ? openAfter(over.settled, facts) : decide(instance, bindings, book, facts, over.settled)
    const finalThroughMs = base !== undefined && (result.finalThroughMs === null || result.finalThroughMs < base.throughMs) ? base.throughMs : result.finalThroughMs
    return { ...result, finalThroughMs }
  }

  /** By a domain, or a stretch of it, where steps went on when it was last decided, and the names under which the time up to each is decided. */
  readonly #endsKnown = new Map<string, { readonly ends: readonly EndSaid[]; readonly names: readonly string[] }>()
  /** By a book and the votes that a step names: what they say. It is the same whatever comes later. */
  readonly #endsSaid = new WeakMap<VoteBook, Map<string, VoteBook>>()
  /** By the name of an end, what the time up to it is decided by: its votes, and those of whoever left before. */
  readonly #endsBooks = new Map<string, ReturnType<VoteBook['only']> & { readonly said: VoteBook }>()

  /**
   * What the votes that steps named decide, each up to where the domain goes on after it. `open`: some of them are missing, or they don't reach that time.
   * Then nothing after it is final.
   */
  #decideEnds(domain: string, instance: string, bindings: readonly FinalitySegment[], ends: readonly EndSaid[], floor: number, segmentsOf: (policy: ResolvedSettlement, ends: readonly EndSaid[]) => readonly SignerSegment[], decide: (name: string, end: EndSaid, said: VoteBook, before: Settled | null) => DomainDecisions): { readonly settled: Settled | null; readonly open: boolean } {
    let settled: Settled | null = null
    for (const [i, end] of ends.entries()) {
      const { throughMs } = end
      if (throughMs <= Math.max(floor, settled?.throughMs ?? Number.NEGATIVE_INFINITY)) continue
      // Nothing was closed since the log began
      if (throughMs < this.#genesis.createdAtMs) { settled = { throughMs, of: () => 'refused' }; continue }
      const said = this.#saidBy(domain, end.votes), policy = settlementOf(bindings.findLast(b => b.from <= throughMs + 1)?.verifier ?? NO_VERIFIER)
      if (!(said instanceof VoteBook) || policy === null) return { settled, open: true }
      // Those who would have the say next say no more than these votes
      const voters = segmentsOf(policy, ends.slice(0, i)).findLast(s => s.from <= throughMs + 1)?.signers ?? [], name = nameOfEnd(instance, end), had = this.#endsBooks.get(name)
      const by = this.#votes.book(domain).only(said, new Set(voters))
      if (had?.said !== said || had.mark !== by.mark) {
        this.#forgetDecided(name)
        this.#endsBooks.set(name, { ...by, said })
      }
      const { decisions, finalThroughMs } = decide(name, end, this.#endsBooks.get(name)!.book, settled)
      if (finalThroughMs === null || finalThroughMs < throughMs) return { settled, open: true }
      settled = { throughMs, of: fact => (decisions.get(fact.id) === 'accepted' ? 'accepted' : 'refused') }
    }
    return { settled, open: false }
  }

  /** What these votes on `domain` say with those before them, or which of them are missing. */
  #saidBy(domain: string, votes: readonly string[]): ReturnType<VoteBook['asOf']> {
    const book = this.#votes.book(domain), known = this.#endsSaid.get(book) ?? new Map<string, VoteBook>(), key = votes.join()
    const said = known.get(key) ?? book.asOf(votes)
    if (said instanceof VoteBook) this.#endsSaid.set(book, known.set(key, said))
    return said
  }

  /**
   * A step named another place where `domain` goes on, or one was gone back over: what was decided after the first that differs is decided anew. What was final
   * here only by votes that count no more goes back, and whoever looks at it is told (`givenUp`).
   */
  #endsMoved(domain: string, instance: string, ends: readonly EndSaid[]): void {
    const known = this.#endsKnown.get(instance), names = ends.map(end => nameOfEnd(instance, end)), first = names.findIndex((name, i) => name !== known?.names[i])
    if (first < 0 && names.length === (known?.names.length ?? 0)) return
    this.#endsKnown.set(instance, { ends, names })
    const at = first < 0 ? names.length : first, afterMs = Math.min(...[ends[at], known?.ends[at]].map(end => end?.throughMs ?? Number.POSITIVE_INFINITY))
    this.#forgetDecided(instance)
    for (const name of known?.names ?? []) if (!names.includes(name)) { this.#forgetDecided(name); this.#endsBooks.delete(name) }
    if ((this.#cutReached.get(domain) ?? Number.NEGATIVE_INFINITY) <= afterMs) return
    this.#goesBack(domain, afterMs, (ends[at] ?? known!.ends[at])!.atMs)
  }

  /** What was final of `domain` past `afterMs` is so no more, by a step of `atMs`. */
  #goesBack(domain: string, afterMs: number, atMs: number): void {
    perfCount('session.ends.wentBack')
    this.#cutReached.delete(domain)
    this.#decisions.delete(domain)
    const were = (this.#settledHistory.get(domain) ?? []).flatMap(({ factId, entry }) => (entry.head.at! > afterMs && this.#settledFactIds.get(domain)?.has(factId) === true ? [factId] : []))
    for (const id of were) this.#settledFactIds.get(domain)!.delete(id)
    this.#wereFinal.set(domain, [...this.#wereFinal.get(domain) ?? [], ...were])
    // The folds show it as final: what stays is folded again
    this.#dropFolds(domain)
    this.#foldSnapshots.delete(domain)
    this.#store?.dropFoldSnapshot(domain)
    const own = this.#startedOwn.get(domain), base = this.#checkpointBases.get(domain)
    // A state of its own fold that rests on it goes too. The entries before it are in this device's store
    if (own !== undefined && base !== undefined && base.throughMs > afterMs && base.positionMs < atMs) void this.#whileOpen(() => this.#withDomainLock(domain, () => this.#foldAnew(domain))).catch(() => undefined)
  }
  /** By domain, what was final until a step named votes that don't decide it, in its order: looked at once the domain is decided again (`#tellWereFinal`). */
  readonly #wereFinal = new Map<string, readonly string[]>()

  /** What was final and isn't accepted any more is noted for this device's person, and its own writes among it are written again. */
  #tellWereFinal(domain: string, { decisions }: DomainDecisions): void {
    const were = this.#wereFinal.get(domain)
    if (were === undefined) return
    this.#wereFinal.delete(domain)
    const order = were.filter(id => decisions.get(id) !== 'accepted')
    if (order.length === 0) return
    // Votes say nothing of when: it was final no earlier than its date
    const known = this.#entries.known.get(domain), entries = this.#noteGivenUp(domain, order.map(id => ({ height: 0, order: [id], since: { contactMs: 0, atMs: known?.get(id)?.head.at ?? this.#now() } })))
    this.#store?.putGivenUp(domain, [], entries)
    queueMicrotask(() => { this.#tellGivenUp(entries) })
  }

  /**
   * Where each domain goes on once `gone` vote no more, for the step that lets them go (`SignerChange`): those whose voters are too few without them to close the time
   * up to the step. It is the time that is final here now, with the last vote that this device has of everybody who voted there. Asks the service first.
   * `silent`: only if the log has waited for one of them longer than for a voter who is there. The step comes days later, and what voters who are there
   * close until then would be decided once more. `rules`: the step replaces whoever orders these, so it names their last batch here.
   */
  async endsWithout(gone: ReadonlySet<string>, { silent = false, rules = false }: { readonly silent?: boolean; readonly rules?: boolean } = {}): Promise<EndsNamed> {
    const out: Record<string, [number, string[]]> = {}, domains = this.#allDomains(), replaced = rules && this.#rulesOrdered()
    const few = () => domains.filter(domain => this.#endWithout(domain, gone) !== null)
    if (this.host !== null && (replaced || few().length > 0)) for (const domain of [AUTHORITY_DOMAIN, ...few().filter(d => d !== AUTHORITY_DOMAIN)]) await this.#pullDomain(domain).catch(() => undefined)
    if (replaced && (!silent || this.#authorityView!.unplaced().some(({ entry }) => entry.head.at! < this.#staleBy(this.#sequencePolicy(AUTHORITY_DOMAIN)!)))) {
      const { chain } = this.#laneRecord(AUTHORITY_DOMAIN)!
      out[AUTHORITY_DOMAIN] = [Math.max(chain.atMs, 0), [chain.head]]
    }
    if (silent && !few().some(domain => this.#waitsFor(domain, gone))) return out
    for (const domain of domains) {
      const end = this.#endWithout(domain, gone)
      if (end !== null) out[domain] = end
    }
    return out
  }

  /** What came before then waits for longer than whoever closes or orders takes. */
  #staleBy({ intervalMs, quietMs }: VotePace): number { return this.#now() - intervalMs - quietMs }

  #waitsFor(domain: string, voters: ReadonlySet<string>): boolean {
    const policy = this.#settlement(domain), { waitingOn = [], finalThroughMs = null } = this.#decide(domain) ?? {}
    if (policy === null || !waitingOn.some(by => voters.has(by))) return false
    const from = finalThroughMs ?? Number.NEGATIVE_INFINITY, until = this.#staleBy(policy)
    for (const { t } of this.#heldTimes(domain)) if (t > from && t < until) return true
    return false
  }

  #endWithout(domain: string, gone: ReadonlySet<string>): [number, string[]] | null {
    const view = this.#authorityView, bindings = this.#finalityBindings(domain), last = bindings.at(-1), policy = last === undefined ? null : settlementOf(last.verifier), book = this.#votes.held(domain)
    // An order goes on from its last batch, and voters who settle topics by themselves, or vote while they are there, need nobody to say where
    if (view === null || policy === null || policy.roles.length === 0 || policy.oneLiarIn !== null || this.#byTopic(domain)) return null
    const throughMs = Math.max(this.#decide(domain)?.finalThroughMs ?? Number.NEGATIVE_INFINITY, this.#genesis.createdAtMs - 1, last!.from - 1), next = Math.max(throughMs, view.startsAtMs) + 1
    const segments = view.signerSegments(policy, next, endsIn(bindings)), now = segments.at(-1)!.signers.filter(by => !gone.has(by)), first = segments.findLastIndex(s => s.from <= next)
    if (now.length === 0) return null
    const enough = segments.slice(first).every(seg => {
      const { accept, refuse } = voteWeights(policy, seg)
      return seg.signers.reduce((w, by, i) => w + (now.includes(by) ? voteWeight(seg, i) : 0), 0) >= Math.max(accept, refuse)
    })
    return enough ? null : [throughMs, segments[first]!.signers.flatMap(by => book?.tip(by)?.id ?? []).sort()]
  }

  /** Whether voters settle each topic of `domain` by itself: what its first policy says, for good. */
  #byTopic(domain: string): boolean {
    const first = this.#finalityBindings(domain)[0]
    return first !== undefined && settlesTopics(first.verifier)
  }

  #decideByTopic(domain: string): DomainDecisions {
    const base = this.#checkpointBases.get(domain), bindings = this.#finalityBindings(domain), known = this.#entries.known.get(domain), view = this.#authorityView
    const policyAt = (ms: number): ResolvedSettlement | null => { const b = bindings.findLast(({ from }) => from <= ms); return b === undefined ? null : settlementOf(b.verifier) }
    const { closingEveryMs, quietMs, maxFutureSkewMs } = settlementOf(bindings[0]!.verifier)!, facts: HeldFact[] = []
    for (const [id, entry] of known ?? []) if (base === undefined || entry.head.at! > base.throughMs) facts.push({ id, copies: this.#copiesOf(domain, [id]), t: entry.head.at! })
    // Nothing is decided until the code for it is here
    return this.#members.for(domain)?.places.decide(domain, {
      genesisMs: this.#genesis.createdAtMs, startsMs: base === undefined ? this.#genesis.createdAtMs : base.throughMs + 1, times: { everyMs: closingEveryMs!, waitMs: quietMs, aheadMs: maxFutureSkewMs },
      authorityFinalMs: this.#authorityFinal(), facts,
      votersAt: ms => {
        const policy = policyAt(ms)
        // By their roles nobody can tell who voted before the state this device's authority starts from: then it goes on with the next period
        if (policy === null || policy.closingEveryMs === null || (policy.roles.length > 0 && view !== null && ms <= view.startsAtMs)) return null
        if (policy.oneLiarIn !== null && view !== null) return ms < view.startsAtMs ? null : { policy, ...view.presentVoters(policy, holdsFromMs(VOTING_PERIODS, ms), ms) }
        const voters = (view?.signerSegments(policy, ms) ?? staticSignerSegments(policy)).findLast(s => s.from <= ms)
        return voters === undefined ? null : { policy, groups: [voters], seed: '' }
      },
      entryOf: id => { const entry = known?.get(id); return entry === undefined ? undefined : this.#topicEntry(domain, entry) },
      mayComeNext: ({ id }, { last }) => {
        const entry = known?.get(id), before = known?.get(last.id)
        if (entry === undefined || view === null) return null
        const used = this.#topicEntry(domain, entry)
        if (used === undefined) return null
        // Of an entry for batch programs they alone say who may write it (`programsDecide`)
        if (!view.latest().registers.programsDecide(domain, commandTopics(entry)) && !view.can(entry.by, 'write', this.logId, entry.head.at!)) return false
        // Where others write too, an earlier one may still be on its way
        return { waitMs: before === undefined || before.by === entry.by ? 0 : SHARED_TOPIC_WAIT_MS }
      },
    }) ?? { decisions: new Map(), finalThroughMs: null, waitingOn: [] }
  }

  readonly #topicEntries = new WeakMap<LogEntry, { readonly under: string; readonly entry: UsedEntry }>()
  /** Programs that are being loaded because an entry needs one to say what it uses. */
  readonly #loadingToRead = new Set<string>()
  /** `entry` with the topics it uses, or undefined while the program that says so isn't here. */
  #topicEntry(domain: string, entry: LogEntry): UsedEntry | undefined {
    const atMs = entry.head.at!, commands = commandsOf(entry), topics = [...new Set(commands.map(c => c.topic))], bindings = [...this.#bindingsAt(atMs).values()].filter(b => b.domain === domain)
    const bindsOne = (b: BindRegister, topic: string): boolean => b.topics.includes(topic) || b.topics.includes(templateOf(topic, domain) ?? topic)
    // Only a batch program says itself what an entry uses. One that couldn't take over from the one before leaves that one running
    const runs = bindings.filter(b => takesOver(b) && topics.some(topic => bindsOne(b, topic))).map(b => this.#runsInstead(domain, b) ?? b).find(b => b.interpreterRef === BATCH_INTERPRETER_REF), under = runs === undefined ? '' : `${runs.programHash}/${runs.sinceMs}`
    const known = this.#topicEntries.get(entry)
    if (known?.under === under) return known.entry
    let made: UsedEntry
    // The log's rights judge it as of its own date, and a program that is the first there may have come later than another: only a final authority can tell
    if (runs === undefined) made = { id: entry.id, atMs, writes: topics.sort(), adds: [], reads: [], awaits: [], ruledMs: atMs }
    else {
      const program = this.#modulePrograms?.get(runs.programHash, domain)
      const asked = commands.filter(c => bindsOne(runs, c.topic)), [command] = asked, beside = topics.filter(topic => !bindsOne(runs, topic)).sort()
      if (!isBatch(program) || !program.loaded) { this.#loadToRead(domain, runs); return undefined }
      const alone = asked.length === 1 && command!.input instanceof Uint8Array ? program.bound([command!.input])[0] : null, uses = alone?.uses.some(u => u.name === command!.topic) === true ? alone.uses : []
      const writes = uses.filter(u => u.how === 'write'), turns = [...new Set(writes.map(u => u.turn ?? 0))].sort((a, b) => a - b).map(turn => writes.filter(u => (u.turn ?? 0) === turn).map(u => u.name))
      // What it writes for other programs comes with the last of these, and the log's rights judge that
      turns.push([...turns.pop() ?? [], ...beside])
      made = {
        id: entry.id, atMs, writes: [...writes.map(u => u.name), ...beside], ...turns.length > 1 ? { turns } : {}, adds: uses.filter(u => u.how === 'add').map(u => u.name),
        reads: uses.filter(u => u.how === 'read').map(u => u.name), awaits: uses.filter(u => u.how === 'read' ? u.fixed !== true : u.how === 'write' && u.spends !== true).map(u => ({ topic: u.name, throughMs: u.row === true ? atMs - LEAST_NOTICE_MS : atMs })), ruledMs: beside.length === 0 && (runs.sinceMs <= votersFixedMs(VOTING_PERIODS, this.#genesis.createdAtMs, atMs) || runs.revision > 0) ? Number.NEGATIVE_INFINITY : atMs,
      }
    }
    this.#topicEntries.set(entry, { under, entry: made })
    return made
  }

  /** What still runs where the program of `bound` couldn't take over. */
  #runsInstead(domain: string, bound: BindRegister): BindRegister | undefined {
    const engine = this.#engines.get(domain), at = engine?.followed.get(bound.topics[0]!)
    if (engine === undefined || at?.revision !== bound.revision || at.refused === null) return undefined
    const runs = bound.topics.map(topic => engine.getBinding(topic)).find(hash => hash !== undefined)
    return bound.earlier?.findLast(b => b.programHash === runs)
  }

  #loadToRead(domain: string, binding: BindRegister): void {
    const key = `${domain}/${binding.programHash}`
    if (this.#loadingToRead.has(key) || this.#modulePrograms === null) return
    this.#loadingToRead.add(key)
    void this.#whileOpen(async () => {
      const program = await this.#programFor(binding)
      if (isBatch(program)) await program.ready()
      await this.#refold([domain])
    }).catch(() => undefined).finally(() => { this.#loadingToRead.delete(key) })
  }

  /** The highest cut each domain reached in this session (`#ratchet`). */
  readonly #cutReached = new Map<string, number>()

  /**
   * A domain's cut never moves back. Every entry at or before a cut once reached was decided and
   * held, and decisions never change, so a cut reached stays final (specs/tla/VerifierFinality.tla
   * checks that the cut itself is monotone, CutMonotone; this keeps a fold from ever going back should a view
   * of the votes still compute a lower one).
   */
  #ratchet(domain: string, decided: DomainDecisions): DomainDecisions {
    const reached = this.#cutReached.get(domain)
    if (reached !== undefined && (decided.finalThroughMs === null || decided.finalThroughMs < reached)) return { ...decided, finalThroughMs: reached }
    if (decided.finalThroughMs !== null) this.#cutReached.set(domain, decided.finalThroughMs)
    return decided
  }

  /** Only this device's command entries. Retries keep the first clock time, explicit dates stay fixed. */
  readonly #origins = new Map<string, number | null>()
  /**
   * Per domain, this device's writes whose signers have not decided them yet (written here, or read
   * back from this device's store): what `#sweepOwnWrites` looks at after a fold, instead of every
   * decision of the domain.
   */
  readonly #ownUndecided = new Map<string, Set<string>>()

  /**
   * This device's writes in `domain` dated at or before `throughMs` that are not settled: unsent,
   * sent and not decided by the signers yet, or to be written again (`#againAt`).
   */
  #ownUnsettled(domain: string, throughMs: number): Map<string, LogEntry> {
    const facts = this.#entries.known.get(domain), decided = this.#decisions.get(domain)?.decisions
    const out = new Map<string, LogEntry>()
    const note = (id: string) => {
      const entry = facts?.get(id)
      // The service refused it for good: its entry is gone already
      if (entry === undefined || entry.head.at! > throughMs) return
      // Settled before the base was installed (an entry with a hidden time is read again all the same)
      if (this.#behindBase(domain, entry)) return
      if (decided?.has(id) === true && this.#againAt(domain, id) === null) return
      out.set(id, entry)
    }
    for (const id of this.#ownUndecided.get(domain) ?? []) note(id)
    for (const item of this.#pendingOutbox) if (item.domain === domain && commandTopics(item.entry).length > 0) note(item.factId)
    return out
  }

  /**
   * How many writes of this device are to be written again (`#againAt`) and have left the outbox: no other device has them in
   * the state yet.
   */
  get rewritesDue(): number {
    const due = new Set<string>()
    for (const [domain, ids] of this.#ownUndecided) for (const id of ids) if (this.#againAt(domain, id) !== null) due.add(id)
    for (const item of this.#pendingOutbox) due.delete(item.factId)
    return due.size
  }

  /** Whether a write of this device in `domain` dated at or before `throughMs` is not settled yet (`settleOwnWrites`). */
  hasOwnUndecided(name: string, throughMs = Number.POSITIVE_INFINITY): boolean {
    const domain = this.domainOf(name)
    return this.#ownUnsettled(domain, throughMs).size > 0
  }

  /** Whether `entry` is dated at or before the cut of the checkpoint `domain` started from. */
  #behindBase(domain: string, entry: LogEntry): boolean {
    const base = this.#checkpointBases.get(domain)
    return base !== undefined && entry.head.at! <= base.throughMs
  }

  /** Per domain, since when a checkpoint waits for this device's own writes (`settleOwnWrites`). */
  readonly #settlingSince = new Map<string, number>()

  /**
   * Before a checkpoint through `throughMs` replaces `domain`'s base, and with it every entry behind
   * its cut: find out what became of this device's own writes there, and write again those that came
   * too late. The signers' statements alone decide that, and the service keeps them when it drops
   * the bodies before a checkpoint, so this also works for a device behind the kept history. A write
   * they took is in the checkpoint's state. One refused as late is written again on the state held
   * now (`#requeueNow`), so it is stored under its new time before the old entry goes. False when
   * that is not done yet: the base stays, and the next sync goes on.
   *
   * It never waits for good, since a device behind the kept history can go on only from the
   * checkpoint: a write still open after `OWN_WRITES_WAIT_MS` (no key to send it, a signer that
   * signed two chains, a program that does not load) is kept in the store, outside the fold, and
   * reads as refused (`refusalOf`), so the person hears of it. It is not written again by itself:
   * it may be in the checkpoint's state, and would count twice.
   */
  settleOwnWrites(name: string, throughMs: number): Promise<boolean> {
    const domain = this.domainOf(name)
    return this.#whileOpen(async () => {
      const done = (): true => { this.#settlingSince.delete(domain); return true }
      if (!this.hasOwnUndecided(domain, throughMs)) return done()
      await this.#pullVotes(domain)
      await this.#rebuildDomainEngine(domain)
      await this.writeLateAgain({ domain, throughMs })
      const open = this.#ownUnsettled(domain, throughMs)
      if (open.size === 0) return done()
      const since = this.#settlingSince.get(domain) ?? this.#now()
      this.#settlingSince.set(domain, since)
      if (this.#now() - since < OWN_WRITES_WAIT_MS) return false
      for (const [id, entry] of open) {
        this.#keepRefusal(domain, id, entry, this.refusalOf(id) ?? { code: 'undetermined', reason: 'the log went on from a later state before its signers decided this write; it may be in it' })
        this.#ownUndecided.get(domain)?.delete(id)
        this.#leaveOutbox(id)
        this.#entries.forget(domain, this.#entries.rows(domain, id).map(row => row.copy))
        perfCount('session.ownWrite.refused:undetermined')
      }
      return done()
    })
  }

  /** Whether a checkpoint waits for this device's own writes in `domain` (`settleOwnWrites`). */
  settlesOwnWrites(domain: string): boolean {
    return this.#settlingSince.has(domain)
  }

  /** Whether a checkpoint waits for this device's own writes (`settleOwnWrites`): time alone may end that, and no notice says so. */
  get settlingOwnWrites(): boolean {
    return this.#settlingSince.size > 0
  }

  /** When (`now`) the next of those waits ends, decided or not. Null: none has its end ahead. */
  get ownWritesDueAt(): number | null {
    const now = this.#now(), ahead = [...this.#settlingSince.values()].map(since => since + OWN_WRITES_WAIT_MS).filter(due => due > now)
    return ahead.length === 0 ? null : Math.min(...ahead)
  }

  /** Only `domains` still have a checkpoint to take: no other one waits (none is offered for it any more, or it could not be read). */
  settlingOnly(domains: ReadonlySet<string>): void {
    for (const domain of this.#settlingSince.keys()) if (!domains.has(domain)) this.#settlingSince.delete(domain)
  }

  #leaveOutbox(factId: string): void {
    const at = this.#pendingOutbox.findIndex(item => item.factId === factId)
    if (at < 0) return
    this.#pendingOutbox.splice(at, 1)
    this.#store?.deleteOutbox(factId)
  }

  /** The votes on `domain` the service holds past those read, without its entries. */
  async #pullVotes(domain: string): Promise<void> {
    if (this.host === null) return
    const entries = this.#at.cursors.get(domain) ?? ''
    for (;;) {
      const votesAfter = this.#at.voteCursors.get(domain) ?? ''
      const page = await this.#pull(domain, { entries, votes: votesAfter })
      await this.#takeVotes(domain, page.votes, 'service', { keys: page.keys })
      if (page.nextVotes === votesAfter) return
      this.#at.voteCursors.set(domain, page.nextVotes)
    }
  }

  /** The first copy held of an entry. */
  #rowOf(domain: string, factId: string): KeptEntry { return this.#entries.rows(domain, factId)[0]! }

  /** Remember a refusal past its entry, which a later checkpoint takes the place of; also after a restart. */
  #keepRefusal(domain: string, factId: string, entry: LogEntry, refusal: { readonly code: string; readonly reason?: string }): void {
    const { code, reason } = refusal
    this.#refusedWrites.set(factId, { domain, code, ...(reason !== undefined ? { reason } : {}), commandId: entry.request!.id })
    this.#store?.putRefusal({ domain, factId, row: this.#rowOf(domain, factId), code, ...(reason !== undefined ? { reason } : {}) })
  }

  /** Keep why this device's writes of `domain` at or before `throughMs` were refused (`refusalOf`), before their entries go. */
  #keepRefusals(domain: string, throughMs: number): void {
    for (const [id, entry] of this.#entries.known.get(domain) ?? []) {
      if (entry.head.at! > throughMs || !this.#origins.has(id)) continue
      const refusal = this.refusalOf(id)
      if (refusal !== undefined) this.#keepRefusal(domain, id, entry, refusal)
      // One written again under a new time need not go out any more
      this.#leaveOutbox(id)
    }
  }

  #noteOwnWrite(domain: string, factId: string, origin: number | null): void {
    this.#origins.set(factId, origin)
    // The authority's entries are not written again; their own paths answer for them
    if (domain === AUTHORITY_DOMAIN) return
    let ids = this.#ownUndecided.get(domain)
    if (ids === undefined) this.#ownUndecided.set(domain, ids = new Set())
    ids.add(factId)
  }

  /**
   * Whether this device's write `factId` of `domain`, refused by its signers, is written again
   * (`#requeueNow`): refused as late (not dated before the log's genesis), dated by the clock (not
   * at a time asked for) and not written again yet. A write that reached the signers after they closed its
   * date (a device offline, slow or loaded) is the user's still: it is dated anew, as often as it takes, unless it would
   * undo a newer write of this device (`#undoesNewer`, asked before it is written).
   */
  #lateRewritable(domain: string, factId: string): boolean {
    const entry = this.#entries.known.get(domain)?.get(factId)
    return entry !== undefined && (this.#decisions.get(domain)?.decisions.get(factId) === 'refused' || this.#madeWhileOut(domain, entry)) && this.#movable(domain, factId)
  }

  /**
   * From when on this device's write `factId` of `domain`, which the fold here refuses as past the limit for guests, isn't past it any more, or null: it
   * isn't refused for that, or it stays so. Sent where nothing ever becomes final, it stays: it could count after all, and then twice.
   */
  #pastLimit(domain: string, factId: string): number | null {
    const again = /^GUEST_LIMIT:(\d+)$/u.exec(this.#engines.get(domain)?.ahead.getOutcome(factId, 0)?.reason ?? '')?.[1]
    if (again === undefined || this.#decisions.get(domain)?.decisions.get(factId) === 'refused' || (!this.#unsent.has(factId) && this.#settlement(domain) === null && this.#sequencePolicy(domain) === undefined)) return null
    return this.#movable(domain, factId) ? Number(again) : null
  }

  /**
   * From when on this device can write in `domain` what `entry` says, under the sign-in it was written with and its own date, or with `anew` dated now: 0 now,
   * `Infinity` once its author signs in again, or may write here again after their right has ended by the clock.
   */
  #mayWriteFrom(domain: string, entry: LogEntry, anew = false): number {
    const { credential } = this.#signInOf(entry), allowance = this.#allowance(domain, credential)
    if (allowance === null) return this.#writeEnded(domain, entry, anew ? this.#nextTime(domain) : entry.head.at!, anew) ? Number.POSITIVE_INFINITY : 0
    // It was written in somebody's name, and isn't sent as nobody's where anyone may write
    if (credential !== null && (allowance === 'none' || credential.expiresAtMs < this.#nextTime(domain))) return Number.POSITIVE_INFINITY
    // A grant that is gone comes back by nothing its author does: written again, it says so
    return allowance === 'none' || allowance.left > 0 ? 0 : allowance.again
  }

  /** Whether its author's right to write `entry` had ended by the clock before `atMs` (`LogAuthorityView.writeEnded`). Where the program decides who may, there is no such right. */
  #writeEnded(domain: string, entry: LogEntry, atMs: number, known = false): boolean {
    const view = this.#authorityView
    return view !== null && isJoined(view.latest().registers, this.identity.id) && view.writeEnded(this.identity.id, domain, atMs, known) && !view.latest().registers.programsDecide(domain, commandTopics(entry))
  }

  /** The sign-in that `entry` goes out with when it is written again: this device's present one, where that is the same account's. */
  #signInOf(entry: LogEntry): { readonly credential: ReturnType<typeof credentialOf>; readonly notes: readonly EntryStatement[] } {
    const written = credentialOf(entry), now = this.#guestCredential, { notes } = entry
    if (written === null || now === null || now.accountId !== written.accountId) return { credential: written, notes }
    return { credential: { accountId: now.accountId, ...now.attestation }, notes: notes.map(note => note.relation === 'credential' ? credentialNote(now.accountId, now.attestation) : note) }
  }

  /**
   * When this device's write `factId` is written again, dated by then, with the same request id: 0 now, a time, `Infinity` once something else has
   * happened, null never. A late one, and one past the limit for guests, waits until its author can write again (`#mayWriteFrom`). If the device didn't
   * know of the others' writes and sent one past the limit, it waits before that until its refusal is final and it can't count any more. So nobody has to come back and write anything anew, and nothing counts twice. `throughMs`: a checkpoint through it takes the
   * place of the entries before.
   */
  #againAt(domain: string, factId: string, throughMs = Number.NEGATIVE_INFINITY): number | null {
    const late = this.#lateRewritable(domain, factId)
    if (!late && this.#pastLimit(domain, factId) === null) return null
    // Somebody has it, and it may count after all
    if (!late && !this.#unsent.has(factId) && this.factStatus(domain, factId) !== 'final') return Number.POSITIVE_INFINITY
    const entry = this.#entries.known.get(domain)!.get(factId)!
    return entry.head.at! <= throughMs ? 0 : this.#mayWriteFrom(domain, entry, true)
  }

  /**
   * What this device's write `factId` waits for until it is written again, where its author has to know: the next window for guests, a new sign-in, that
   * somebody lets them write here again, since their right has ended by the clock, or the word of the signers on a later write of this device (`voters`).
   */
  waitsFor(factId: string): { readonly reason: 'guest-limit'; readonly againMs: number } | { readonly reason: 'sign-in' | 'right-ended' | 'voters' } | null {
    const domain = [...this.#ownUndecided].find(([, ids]) => ids.has(factId))?.[0]
    if (domain === undefined) return null
    const past = this.#pastLimit(domain, factId), late = this.#lateRewritable(domain, factId)
    if (past === null && !late) return null
    const entry = this.#entries.known.get(domain)!.get(factId)!
    const from = late || this.#unsent.has(factId) || this.factStatus(domain, factId) === 'final' ? this.#mayWriteFrom(domain, entry, true) : past!
    return from === Number.POSITIVE_INFINITY ? { reason: this.#allowance(domain, this.#signInOf(entry).credential) === null ? 'right-ended' : 'sign-in' } : past === null && from === 0 ? (this.#ownWritesAfter(domain, factId).some(w => w.standing === 'out') ? { reason: 'voters' } : null) : { reason: 'guest-limit', againMs: Math.max(from, past ?? 0) }
  }

  /** Writes of the outbox that no sync moves (`waitsFor`). */
  get waitingCount(): number { return this.#pendingOutbox.filter(item => ![undefined, 'voters'].includes(this.waitsFor(item.factId)?.reason)).length }

  /**
   * Whether a certificate held here names `factId`: nobody refuses it or lets it go then. Also one of a batch that the log didn't go on from, whose
   * entries may still get another place.
   */
  #isOrdered(domain: string, factId: string): boolean { return this.#laneRuntime?.runtime.names(domain, factId) === true }

  /** Whether this device's write `factId` can be written again at all. */
  #movable(domain: string, factId: string): boolean {
    if (this.#origins.get(factId) == null || this.#superseded.has(factId) || this.#refusedWrites.has(factId)) return false
    // What the log withdrew does not come back under another id
    if (this.withdrawal(domain, factId) === 'final') return false
    const facts = this.#entries.known.get(domain)
    const entry = facts?.get(factId)
    if (facts === undefined || entry === undefined) return false
    // A write of commands (an entry of claims alone is made again by its derivations) that this device alone can sign: whoever signs along signs its id
    if (entry.by !== this.identity.id || commandTopics(entry).length === 0 || entry.takes !== null || entry.along.length > 0) return false
    if (entry.head.at! < this.#genesis.createdAtMs) return false
    return this.revisedWrite(factId) === undefined
  }

  /** Whether this device wrote `entry` when its person's right to had ended by the clock, and gave it to nobody: dated then it can't count, so it is written again. */
  #madeWhileOut(domain: string, entry: LogEntry): boolean {
    return entry.head.at !== null && this.#unsent.has(entry.id) && this.factStatus(domain, entry.id) !== 'final' && this.#writeEnded(domain, entry, entry.head.at)
  }

  /** Whether the log withdrew `factId` of `domain`: `open` while its signers may still refuse the withdrawal. */
  withdrawal(name: string, factId: string): 'none' | 'open' | 'final' {
    const domain = this.domainOf(name)
    const view = this.#authorityView
    if (view === null || !view.withdrawn(domain, factId)) return 'none'
    return view.withdrawn(domain, factId, this.#authorityFinal()) ? 'final' : 'open'
  }

  /** Refused writes of this device whose withdrawal is open: written again only if it is refused (`#requeueNow`). */
  readonly #withdrawalOpen = new Map<string, string>()

  /** Late writes of this device that stay refused: written again, each would undo a newer write of it. */
  readonly #superseded = new Set<string>()

  /**
   * This device's live writes after its write `factId` on a topic that one writes, in log order.
   * Other devices can share the identity, so author equality alone is insufficient.
   */
  #newerOwnWrites(domain: string, factId: string): LogRow[] {
    const facts = this.#entries.known.get(domain)
    const entry = facts?.get(factId), origin = this.#origins.get(factId)
    if (facts === undefined || entry === undefined || origin == null) return []
    const topics = new Set(commandTopics(entry)), command = entry.request?.id
    const newer: LogRow[] = []
    for (const [id, f] of facts) {
      const made = this.#origins.get(id)
      // One dated at a time asked for stands at that time
      if (id === factId || made === undefined || (made ?? f.head.at!) <= origin || f.request?.id === command) continue
      if (this.#refusedWrites.has(id) || this.#decisions.get(domain)?.decisions.get(id) === 'refused') continue
      if (commandTopics(f).some(t => topics.has(t))) newer.push({ id, entry: f, t: f.head.at! })
    }
    return newer.sort(compareAuthored)
  }

  /**
   * Whether `moved`, writes of this device written again now in this order, would undo one of
   * `newer` (its writes after them). Topics are opaque, so it is tried on a copy of the state: the
   * moved ones, then each newer one again. Where each of those is still accepted and changes nothing, what it did
   * stands beside the late write (two notes of one topic); a second value of the same record, an
   * append, a removed record or an assumed last write shows as a change or a refusal. Null: the state it would be tried on is not folded yet.
   */
  async #undoesNewer(domain: string, moved: readonly LogEntry[], newer: readonly LogEntry[], beside: LateTrial): Promise<boolean | null> {
    if (newer.length === 0) return false
    const unknown = (error: unknown): null | true => error instanceof FoldInterruptedError && error.reason === 'fact-unfinished' ? null : true
    const state = await this.#withoutLate(domain, beside).catch(unknown)
    if (state === null || state === true) return state
    const engine = state.trial()
    // What a guest has left is asked before (`#againAt`), and is less here by the writes that are tried again
    const tryOn = async (f: LogEntry): Promise<boolean> => {
      const outcomes = await this.#fold(engine, [this.#trialOf(domain, f, { unlimited: true })])
      return outcomes.length > 0 && outcomes.every(o => o.status === 'accepted')
    }
    try {
      await this.#syncBindings(engine, domain, Number.MAX_SAFE_INTEGER)
      // Refused by its own program it changes nothing: written again, it says why
      let changes = false
      for (const f of moved) if (await tryOn(f)) changes = true
      if (!changes) return false
      const before = engine.rows()
      const changed = (topic: string): boolean => {
        if (!before.states.has(topic)) return false
        const now = engine.getTopicState(topic), was = before.states.get(topic)
        return now !== was && forkStateDigest(now) !== forkStateDigest(was)
      }
      for (const f of newer) if (!await tryOn(f) || commandTopics(f).some(changed)) return true
      return [...engine.changedSince(before)].some(changed)
    } catch (error) {
      return unknown(error)
    }
  }

  /**
   * The state a late write is tried on: `domain`'s without the late ones that only show (`#lateRows`), and with those of `beside` on top. `true` where a later
   * write read what a late one wrote, so that it can't be folded without it unless its programs run again: it goes behind it then.
   */
  async #withoutLate(domain: string, beside: LateTrial): Promise<DomainFoldEngine | true> {
    const live = this.#engines.get(domain)
    if (live === undefined) return true
    if (beside.engine === null) {
      const late = new Set(this.#heldRows(domain).rows.flatMap(r => r.late === true ? [r.id] : []))
      const engine = late.size === 0 || this.#interrupted.has(domain) ? live.trial() : await this.#foldWithout(domain, late)
      if (engine === null) return true
      await this.#syncBindings(engine, domain, Number.MAX_SAFE_INTEGER)
      beside.engine = engine
    }
    for (const entry of beside.entries.splice(0)) await this.#fold(beside.engine, [this.#trialOf(domain, entry, { unlimited: true })])
    return beside.engine
  }

  /** This device's stored writes nobody was given yet, by domain (`StoredOutboxItem.unsent`), a sibling tab's too. */
  readonly #unsent = new Map<string, string>()
  /** Writes of this device that came back from the service or a link: somebody else holds them. */
  readonly #heldElsewhere = new Set<string>()
  /** When this device was last away from the service: what is dated before waited for it. */
  #awayUntil = Number.NEGATIVE_INFINITY

  #noteHeld(domain: string, factId: string): void {
    if (!this.#origins.has(factId) || this.#heldElsewhere.has(factId)) return
    this.#heldElsewhere.add(factId)
    if (this.#heldBack.has(domain)) this.#scheduleRequeue()
  }

  /** Whether this device keeps a write of `domain` made now to itself for now: marked so, it can still move. */
  #writesUnsent(domain: string, entry: LogEntry): boolean {
    const { id: factId, head } = entry
    this.#unsent.set(factId, domain)
    if (this.#mayWriteFrom(domain, entry) > 0) return true
    if (this.host === null || !this.#online || !this.#at.answers || this.#heldBackTimes(domain).has(head.at!)) return true
    this.#unsent.delete(factId)
    return false
  }

  /** Writes of this device not stored yet: given to nobody until they are. */
  readonly #storing = new Set<string>()

  /**
   * `factIds` of `domain` are about to be given to a link or the service: note that durably first.
   * Answers those that must not go, since they were written again meanwhile.
   */
  async #handOut(domain: string, factIds: readonly string[]): Promise<ReadonlySet<string>> {
    if (domain === AUTHORITY_DOMAIN) {
      const moved = new Set<string>(), given = (kept: KeptEntry): KeptEntry | null => kept.mine === undefined ? null : { ...kept, mine: { ...kept.mine, given: true } }
      for (const id of factIds) {
        const row = this.#entries.row(domain, id), entry = this.#entries.entry(domain, id)
        if (row?.mine === undefined || entry === undefined || row.mine.given === true) continue
        if (this.#store !== null && !await this.#store.noteMade({ row, entry }, given)) moved.add(id)
        else this.#entries.note(domain, id, kept => given(kept) ?? kept)
      }
      return moved
    }
    const first = factIds.filter(id => this.#unsent.has(id))
    if (first.length === 0) return NO_IDS
    if (this.#store === null) { for (const id of first) this.#unsent.delete(id); return NO_IDS }
    const moved = await this.#store.handOut(first)
    for (const id of first) if (!moved.has(id)) this.#unsent.delete(id)
    // By a sibling tab: take what it wrote in their place
    if ([...moved].some(id => this.#entries.known.get(domain)?.has(id) === true)) await syncFromStore(this.#persistenceAccess)
    return moved
  }

  /**
   * Before the outbox goes: where a write of it is older than its window, or the service did not
   * answer last, read what the signers said and settle the late ones. When this looked.
   */
  async #checkLateWrites(): Promise<number> {
    const at = this.#now()
    if (this.host === null || !this.#online) return at
    if (!this.#at.answers || this.#awayUntil === Number.NEGATIVE_INFINITY) this.#awayUntil = at
    const old = new Set(this.#pendingOutbox.filter(item => this.#agedAt(item, at)).map(item => item.domain))
    // A request that says nothing about the writes goes first: while it fails, none of them counts as given away
    if (old.size > 0 || (!this.#at.answers && this.#pendingOutbox.length > 0)) {
      const reads = await this.#refreshAuthority()
      this.#at.answers = true
      // The service refuses each write by itself: nothing of the log can be read first
      if (!reads) return at
    }
    for (const domain of old) {
      try {
        await this.#pullDomain(domain)
      } catch (err) {
        if (!isReadRefused(err)) throw err
      }
      if (!this.#at.prunedBehind.has(domain) && !this.#heldForCheckpoint.has(domain)) continue
      await this.#pullVotes(domain)
      await this.#rebuildDomainEngine(domain)
    }
    if ([...this.#ownUndecided.keys()].some(d => this.#sweepOwnWrites(d).length > 0)) await this.writeLateAgain()
    return at
  }

  /** Whether an outbox item had waited so long at `at` that its signers may well have closed its date. Asking first only saves sending it in vain. */
  #agedAt(item: PendingOutboxItem, at: number): boolean {
    return this.#origins.get(item.factId) != null && this.#aged(item.domain, item.entry.head.at!, at)
  }

  #aged(domain: string, t: number, at: number): boolean {
    const policy = this.#settlement(domain) ?? this.#sequencePolicy(domain)
    return policy != null && t + (t < this.#awayUntil ? Math.min(policy.quietMs, STALE_MS) : STALE_MS) <= at
  }

  /** Where this device's write stands (`OwnStanding`), or null: refused for good, it is none any more. */
  #standingOf(domain: string, factId: string, entry: LogEntry, queued: ReadonlySet<string>): OwnStanding | null {
    if (this.#refusedWrites.has(factId) || this.#superseded.has(factId)) return null
    // Taken back for good, or perhaps: what the log withdrew must not come back under another id
    const withdrawal = this.withdrawal(domain, factId)
    if (withdrawal !== 'none') return withdrawal === 'final' ? null : 'out'
    const decision = this.#decisions.get(domain)?.decisions.get(factId)
    if (decision === 'refused') return this.#lateRewritable(domain, factId) ? 'free' : null
    if (!this.#unsent.has(factId) && this.#againAt(domain, factId) === 0) return 'free'
    if (decision === 'accepted' || this.#origins.get(factId) == null) return 'taken'
    // Listed in a vote of this device's own, its id went out
    if (this.#unsent.has(factId) && !this.#copiesOf(domain, [factId]).some(copy => this.#votes.held(domain)?.listedBy(this.#votes.self, copy) === true)) return 'free'
    // An order's window says that it is in time. A voter's word is known only once it is given
    const windowMs = this.#sequencePolicy(domain)?.windowMs ?? 0
    return (this.#heldElsewhere.has(factId) || !queued.has(factId)) && entry.head.at! + windowMs > this.#hostNow() ? 'taken' : 'out'
  }

  /** This device's writes made after its write `factId` on its topics, followed from write to write (`writesFollowing`). */
  #ownWritesAfter(domain: string, factId: string): OwnWrite[] {
    const facts = this.#entries.known.get(domain), entry = facts?.get(factId), from = this.#origins.get(factId)
    if (facts === undefined || entry === undefined || from == null) return []
    const own: OwnWrite[] = [], queued = new Set(this.#pendingOutbox.map(item => item.factId))
    for (const [id, origin] of this.#origins) {
      const f = facts.get(id), place = origin ?? f?.head.at ?? 0
      if (f === undefined || id === factId || place <= from) continue
      const standing = this.#standingOf(domain, id, f, queued)
      if (standing !== null) own.push({ id, entry: f, place, topics: commandTopics(f), standing })
    }
    return writesFollowing(commandTopics(entry), own)
  }

  /**
   * What becomes of the late write `factId`:
   * - `again`: written again now, and with it `following`, its later writes, in their old order. `after`: the later ones it was judged by;
   * - `waits`: a later one may be with somebody. Until its signers decided it, `following` is kept back (`#heldBackWrites`);
   * - `stays`: refused for good. It would undo a write the log has;
   * - `soon`: asked again shortly. `gone`: nothing to do any more.
   */
  async #judgeLate(domain: string, factId: string, beside: LateTrial): Promise<{ readonly kind: 'again'; readonly following: readonly OwnWrite[]; readonly after: readonly OwnWrite[] } | { readonly kind: 'waits'; readonly following: readonly OwnWrite[] } | { readonly kind: 'stays' } | { readonly kind: 'soon' } | { readonly kind: 'gone' }> {
    if (this.#againAt(domain, factId) === null) return { kind: 'gone' }
    const entry = this.#entries.known.get(domain)!.get(factId)!, newer = this.#newerOwnWrites(domain, factId).map(r => r.entry)
    const tried = newer.length <= MAX_LATE_CHECKS
    const undoes = tried ? await this.#undoesNewer(domain, [entry], newer, beside) : true
    if (undoes === null) return { kind: 'soon' }
    // The later ones keep their dates
    if (!undoes) return { kind: 'again', following: [], after: [] }
    const after = this.#ownWritesAfter(domain, factId)
    const free = after.filter(w => w.standing === 'free'), taken = after.filter(w => w.standing === 'taken')
    // None of them goes past a write that keeps its place, where it would undo that one. Those between the same two such writes are tried together
    for (let from = Number.NEGATIVE_INFINITY; ;) {
      const later = taken.filter(w => w.place > from)
      if (later.length === 0) break
      const until = Math.min(...later.map(w => w.place))
      const moved = [...from === Number.NEGATIVE_INFINITY ? [entry] : [], ...free.filter(w => w.place > from && w.place <= until).map(w => w.entry)]
      const harms = await this.#undoesNewer(domain, moved, later.map(w => ({ id: w.id, entry: w.entry, t: w.entry.head.at! })).sort(compareAuthored).map(r => r.entry), beside)
      if (harms === null) return { kind: 'soon' }
      if (harms) {
        // Perhaps it can go without the others after all
        const alone = tried ? true : await this.#undoesNewer(domain, [entry], newer, beside)
        return alone === null ? { kind: 'soon' } : alone ? { kind: 'stays' } : { kind: 'again', following: [], after: [] }
      }
      from = until
    }
    if (after.some(w => w.standing === 'out')) return { kind: this.#settlement(domain) === null ? 'stays' : 'waits', following: after }
    // Under its old date a later one may still count where a new one would not
    if (free.length > 0 && (!this.#mayWriteNow(domain, free.flatMap(w => w.topics)) || !this.#expectationsHold(domain, factId, free))) return { kind: 'stays' }
    return { kind: 'again', following: free, after }
  }

  #mayWriteNow(domain: string, topics: readonly string[]): boolean {
    if (this.#mayWriteIn(domain) || this.#authorityView?.latest().registers.programsDecide(domain, topics) === true) return true
    return domainLabel(this.#domainSpecs.get(domain)) === 'public' && this.#authorityView != null && opensWrites(this.#authorityView.latest().registers)
  }

  /** Whether each of `free` still finds what it expects (`LogEntry.expects`) once written again behind everything held now. */
  #expectationsHold(domain: string, factId: string, free: readonly OwnWrite[]): boolean {
    const moving = new Set([factId, ...free.map(w => w.id)])
    const expected = free.flatMap(w => this.#decisions.get(domain)?.decisions.get(w.id) === 'refused' ? [] : w.entry.expects).filter(e => e.entry === null || !moving.has(e.entry))
    if (expected.length === 0) return true
    const last = new Map<string, LogRow>()
    const engine = this.#engines.get(domain)?.ahead
    for (const row of this.#heldRows(domain).rows) {
      if (row.late !== true && !moving.has(row.id) && engine?.getOutcome(row.id, 0)?.status === 'accepted') for (const t of commandTopics(row.entry)) last.set(t, row)
    }
    return expected.every(e => {
      const held = last.get(e.topic)
      return held === undefined || held.id === e.entry
    })
  }

  /**
   * Write the late writes `first` again, and `following` after them, each as a new entry with its
   * command id dated now: the old ones go and the new ones are stored in one step
   * (`LogSessionStore.moveAuthored`). Several first ones have nothing following. How many it wrote: less where something changed since they were
   * judged, which are then judged again.
   */
  async #writeAgain(domain: string, first: readonly string[], following: readonly OwnWrite[], after: readonly OwnWrite[]): Promise<number> {
    let taken = false
    const written = await this.#withDomainLock(domain, async () => {
      const facts = this.#entries.known.get(domain)!
      // One being written now has its date already and must not come before these
      const due = first.filter(id => this.#againAt(domain, id) !== null && this.withdrawal(domain, id) === 'none'), factId = due[0]
      if (this.#writingNow(domain).length > 0 || factId === undefined) return []
      const now = following.length > 0 ? this.#ownWritesAfter(domain, factId) : []
      if (following.length > 0 && (now.length !== after.length || now.some((w, i) => w.id !== after[i]!.id || w.standing !== after[i]!.standing))) return []
      const renamed = new Map<string, string>(), made: { readonly from: LogEntry; readonly open: ReturnType<typeof OpenOwnFn> }[] = []
      // By date, the entries that serve a write (previews, claims): they carry its date
      const serving = new Map<number, string[]>()
      for (const { domain: d, factId: id, entry } of this.#pendingOutbox) {
        if (d !== domain || commandTopics(entry).length > 0) continue
        const at = entry.head.at!, ids = serving.get(at)
        if (ids === undefined) serving.set(at, [id])
        else ids.push(id)
      }
      const ids = [...due, ...following.map(w => w.id)]
      const from = this.#authorNow(domain, this.#lateRewritable(domain, factId) ? facts.get(factId) : undefined), writing = this.#startWriting(domain, from)
      // Whatever is written while these are signed is dated after all of them
      this.#lastAuthored = from + ids.length - 1
      try {
        const again = await this.#runsAgain(domain, ids)
        for (const [i, id] of ids.entries()) {
          const old = facts.get(id)
          // Of what it expects, one of these goes by its new id
          const open = old === undefined ? null : await again.of(old, { ...draftOf(old), at: from + i, notes: this.#signInOf(old).notes,
            expects: old.expects.map(e => ({ ...e, entry: e.entry === null ? null : renamed.get(e.entry) ?? e.entry })) })
          if (open === null) {
            if (following.length > 0) return []
            continue
          }
          renamed.set(id, open.entry.id)
          made.push({ from: old!, open })
        }
        if (made.length === 0) return []
        const items = await (await authoring()).signAgain(this.#authoringAccess, domain, made.map(({ open }) => open)), moves: OwnMove[] = made.map(({ from }, i) => {
          const late = this.#decisions.get(domain)?.decisions.get(from.id) === 'refused', limited = !late && this.#pastLimit(domain, from.id) !== null, { entry, row } = items[i]!
          return {
            domain, from, row: this.#rowOf(domain, from.id), onlyUnsent: !late && !(limited && !this.#unsent.has(from.id)), origin: this.#origins.get(from.id)!,
            serving: (serving.get(from.head.at!) ?? []).filter(s => s !== from.id),
            to: [{ domain, entry, row: { ...row, unsent: true as const }, ...(this.#writers === null ? {} : { writer: this.#writers.id }) }],
            ...(late ? { code: 'late', reason: 'authored before a closed window' } : limited ? { code: 'limit', reason: 'past what a guest may write in its window' } : { code: 'moved', reason: 'written again behind an earlier write that came too late' }),
          }
        })
        let forgotten: ReadonlySet<string>, seqs: readonly number[] = []
        if (this.#store === null) {
          if (moves.some(m => m.onlyUnsent && !this.#unsent.has(m.from.id))) return []
          forgotten = new Set(moves.flatMap(m => [m.from.id, ...m.serving]).filter(id => this.#unsent.has(id)))
        } else {
          const stored = await this.#store.moveAuthored(moves)
          if (stored === null) { taken = true; return [] }
          ;({ forgotten, seqs } = stored)
        }
        for (const m of moves) this.#noteMoved(domain, m.from, m.code, m.reason)
        for (const id of forgotten) this.#forgetOwn(domain, id)
        for (const [i, item] of items.entries()) {
          const seq = seqs[i], { factId: id, entry, row } = item
          this.#entries.hold(domain, row, entry)
          if (commandTopics(entry).length > 0) this.#noteOwnWrite(domain, id, moves[i]!.origin)
          this.#unsent.set(id, domain)
          this.#pendingOutbox.push(seq === undefined ? item : { ...item, seq })
        }
        await this.#rebuildDomainEngineNow(domain)
        for (const m of moves) perfCount(`session.ownWrite.rewritten:${m.code}`)
        return items.map(item => item.factId)
      } finally {
        writing.end()
      }
    })
    // One was handed out meanwhile, or a sibling tab was faster: take what the store has
    if (taken) await syncFromStore(this.#persistenceAccess)
    if (written.length > 0) this.#authoringAccess.notifyAuthored(domain, written)
    return written.length
  }

  /**
   * For writing `ids` again, one after the other: the entry that says the same again. What its run found stays with it, and the clock that run saw, as long
   * as nothing it read has changed. Else it runs once more, by the clock of now. Null: what it rests on isn't folded yet.
   */
  async #runsAgain(domain: string, ids: readonly string[]): Promise<{ of(from: LogEntry, draft: OwnDraft): Promise<ReturnType<typeof OpenOwnFn> | null> }> {
    const { openOwn } = await authoring()
    const ran = (from: LogEntry): boolean => from.clock !== null || claimed(from) || (this.#factSteps.get(from.id)?.size ?? 0) > 0
    const known = this.#entries.known.get(domain)!, engine = ids.some(id => ran(known.get(id)!)) ? await this.#foldWithout(domain, new Set(ids)) : null
    const folds = async (entry: LogEntry): Promise<boolean | null> => {
      // The run that is stopped before it begins is the one nobody has an answer for
      this.#abortable.set(entry.id, AbortSignal.abort())
      try {
        await this.#fold(engine!, [this.#trialOf(domain, entry)])
        return true
      } catch (error) {
        return error instanceof FoldInterruptedError && error.reason === 'fact-unfinished' ? null : false
      } finally { this.#abortable.delete(entry.id) }
    }
    return {
      of: async (from, draft) => {
        const saw = from.clock ?? from.head.at!, topics = commandTopics(from)
        const kept = ran(from) && draft.at - saw <= (this.#engines.get(domain)?.clockBehindMs(topics) ?? 0)
        const unclaimed = draft.notes!.filter(n => n.relation !== 'claim')
        // In a private domain what it claims is sealed for who could read at its date. Another epoch by now: it is claimed once more
        const stays = this.#epochAt(domain, from.head.at!) === this.#epochAt(domain, draft.at)
        const same = openOwn(this.#authoringAccess, domain, { ...draft, clock: kept ? saw : null, ...(stays ? {} : { notes: unclaimed }) })
        if (engine === null) return same
        const holds = await folds(same.entry)
        if (holds !== false) return holds === null ? null : same
        return openOwn(this.#authoringAccess, domain, { ...draft, clock: null, notes: unclaimed })
      },
    }
  }

  /** A copy of the domain's fold without `ids`, to try facts on. */
  async #foldWithout(domain: string, ids: ReadonlySet<string>): Promise<DomainFoldEngine | null> {
    if (!this.#heldRows(domain).rows.some(r => ids.has(r.id))) return this.#engines.get(domain)?.trial() ?? null
    return (await this.#past()).foldWithout(domain, ids)
  }

  /** The write `factId` was written again: it reads as refused, and the new entry stands for it (`revisedWrite`). */
  #noteMoved(domain: string, { id: factId, request }: LogEntry, code: string, reason: string): void {
    this.#refusedWrites.set(factId, { domain, code, reason, commandId: request!.id })
    this.#ownUndecided.get(domain)?.delete(factId)
    const at = this.#pendingOutbox.findIndex(item => item.factId === factId)
    if (at >= 0) this.#pendingOutbox.splice(at, 1)
  }

  /** Forget an entry of this device nobody was given. */
  #forgetOwn(domain: string, factId: string): void {
    this.#entries.drop(domain, factId)
    this.#origins.delete(factId)
    this.#unsent.delete(factId)
    this.#ownUndecided.get(domain)?.delete(factId)
    const at = this.#pendingOutbox.findIndex(item => item.factId === factId)
    if (at >= 0) this.#pendingOutbox.splice(at, 1)
  }

  #noteUnsent(outbox: readonly StoredOutboxItem[]): void {
    this.#unsent.clear()
    for (const item of outbox) if (item.row.unsent === true) this.#unsent.set(item.factId, item.domain)
  }

  /** A sibling tab wrote `moved.factId` again: its new entries stand for it here too, and go from here where the old one did. */
  #takeMoved({ domain, factId, row, code, reason = '', movedTo = [] }: StoredRefusal, loaded: LoadedSessionState): boolean {
    const known = this.#entries.known.get(domain)
    const forgotten = known?.has(factId) === true && loaded.domains.get(domain)?.entries.some(e => this.#entries.entry(domain, e.copy)?.id === factId) !== true
    const queued = this.#pendingOutbox.some(item => item.factId === factId)
    if (!forgotten && !queued) return false
    this.#noteMoved(domain, keptEntry(row)!, code, reason)
    if (forgotten) this.#forgetOwn(domain, factId)
    for (const item of queued ? loaded.outbox : []) {
      if (!movedTo.includes(item.factId) || this.#pendingOutbox.some(i => i.factId === item.factId)) continue
      const entry = keptEntry(item.row)
      if (entry === null) continue
      this.#entries.hold(domain, item.row, entry)
      this.#pendingOutbox.push({ ...item, entry })
      const origin = loaded.domains.get(domain)?.origins.get(item.factId)
      if (origin !== undefined) this.#noteOwnWrite(domain, item.factId, origin)
    }
    return true
  }

  // The wait (`log-late-writes.ts`): nothing of it is stored, it follows from the writes themselves

  /** By domain, the writes last found kept back, to be passed on once they are not. */
  readonly #heldBack = new Map<string, ReadonlySet<string>>()

  /** Since when this session knows a late write nothing is `out` behind: what it rests on may never fold here. */
  readonly #lateSince = new Map<string, number>()

  /**
   * The author times of this device's writes of `domain` kept back now: those past the limit for guests
   * (`#againAt`), the late ones not settled yet and those behind them. While a later one may be with somebody, only its signers' decision
   * says whether all can go in their old order. The later ones are kept back for `LATE_HOLD_MS` at most.
   */
  #heldBackTimes(domain: string, note?: (until: number) => void): ReadonlySet<number> {
    const undecided = this.#ownUndecided.get(domain), decisions = this.#decisions.get(domain)?.decisions
    let held: Set<number> | null = null
    const engine = this.#engines.get(domain)
    for (const id of undecided ?? []) {
      const entry = this.#unsent.has(id) ? this.#entries.known.get(domain)?.get(id) : undefined
      if (entry === undefined) continue
      // One that isn't folded yet waits with those before it
      const at = this.#againAt(domain, id) ?? (engine?.ahead.getOutcome(id, 0) === undefined && decisions?.get(id) !== 'refused' ? this.#mayWriteFrom(domain, entry) : 0)
      if (at === 0 && this.#pastLimit(domain, id) === null) continue
      held ??= new Set()
      held.add(entry.head.at!)
      if (at > 0 && Number.isFinite(at)) note?.(at)
    }
    const late = decisions === undefined || this.#settlement(domain) === null ? [] : [...undecided ?? []].filter(id => decisions.get(id) === 'refused')
      .map(id => ({ id, place: this.#origins.get(id) ?? 0 })).sort((x, y) => x.place - y.place)
    // A late one behind an earlier one kept back waits with it, as do those behind both
    const behind = new Set<string>()
    for (const { id } of late) {
      if (behind.has(id)) continue
      // One the log may have withdrawn holds up nothing
      if (!this.#lateRewritable(domain, id) || this.withdrawal(domain, id) !== 'none') continue
      if (!this.#lateSince.has(id)) this.#lateSince.set(id, this.#now())
      const until = this.#lateSince.get(id)! + LATE_HOLD_MS
      held ??= new Set()
      // It counts nowhere any more: nobody is given it
      held.add(this.#entries.known.get(domain)!.get(id)!.head.at!)
      const after = this.#ownWritesAfter(domain, id)
      if (until <= this.#now()) { for (const w of after) behind.add(w.id); continue }
      // Meanwhile it looks again whether its signers have heard that somebody waits
      note?.(Math.min(until, this.#now() + this.#patience(domain)))
      for (const w of after) {
        behind.add(w.id)
        if (w.standing !== 'taken') held.add(w.entry.head.at!)
      }
    }
    return held ?? NO_TIMES
  }

  /** Within what time the signers of `domain` vote on what is new, where they are there. */
  #patience(domain: string): number { const { quietMs, intervalMs } = this.#settlement(domain) ?? DEFAULT_SETTLEMENT; return Math.max(quietMs, intervalMs) }

  /** The writes of the outbox no link and no service is given now (`#heldBackTimes`), with the entries that serve them (previews, claims), which carry their dates. */
  #heldBackWrites(domain: string, note?: (until: number) => void): ReadonlySet<string> {
    const times = this.#heldBackTimes(domain, note)
    if (times.size === 0) return NO_IDS
    return new Set(this.#pendingOutbox.filter(item => item.domain === domain && times.has(item.entry.head.at!)).map(item => item.factId))
  }

  /** The copies others can get of entries held here. */
  #copiesOf(domain: string, ids: readonly string[]): string[] {
    return ids.flatMap(id => this.#entries.rows(domain, id).flatMap(({ entry, copy }) => entry === undefined ? [] : [copy]))
  }

  /** Pass on what is not kept back any more; true when there was some. */
  #releaseHeldBack(domain: string): boolean {
    const before = this.#heldBack.get(domain)
    let until = Number.POSITIVE_INFINITY
    const held = this.#heldBackWrites(domain, t => { until = Math.min(until, t) })
    if (held.size > 0) this.#heldBack.set(domain, held)
    else this.#heldBack.delete(domain)
    // One domain's may be days away, another's soon
    if (Number.isFinite(until)) this.#due.in('write again', Math.max(50, until - this.#now()), () => { this.#scheduleRequeue() })
    const free = [...before ?? []].filter(id => !held.has(id) && this.#pendingOutbox.some(item => item.factId === id))
    if (free.length > 0) this.#emitPeerFacts({ domain, copies: this.#copiesOf(domain, free), source: 'author' })
    return free.length > 0
  }

  /**
   * After a fold of `domain`: this device's writes there its signers decided leave `#ownUndecided`.
   * Each that is to be written again now is (`#againAt`, `#requeueNow`); each refused for
   * good is counted once by its code (`session.ownWrite.refused:<code>`, a bench budget holds it at
   * 0), and its outcome reads as refused (`refusalOf`). Returns those to write again.
   */
  #sweepOwnWrites(domain: string, throughMs?: number): { readonly domain: string; readonly id: string; readonly entry: LogEntry }[] {
    const ids = this.#ownUndecided.get(domain)
    const decided = this.#decisions.get(domain)?.decisions
    if (ids === undefined) return []
    const again: { domain: string; id: string; entry: LogEntry }[] = []
    let guest: boolean | null = null
    for (const id of ids) {
      const at = this.#againAt(domain, id, throughMs), decision = decided?.get(id)
      if (at === 0) again.push({ domain, id, entry: this.#entries.known.get(domain)!.get(id)! })
      if (at !== null || decision === undefined) continue
      // An earlier one of another guest may still take its place within the limits
      if (decision === 'accepted' && this.factStatus(domain, id) !== 'final' && (guest ??= this.guestAllowance(domain) !== null)) continue
      ids.delete(id)
      if (decision === 'accepted') this.#easeMargin(domain)
      if (decision === 'refused' && this.revisedWrite(id) === undefined) {
        perfCount(`session.ownWrite.refused:${this.refusalOf(id)?.code ?? 'refused'}`)
      }
    }
    if (ids.size === 0) this.#ownUndecided.delete(domain)
    return again
  }

  #requeueing: Promise<void> | null = null

  /** A refusal read back from the store. */
  #restoreRefusal({ domain, factId, row, code, reason }: StoredRefusal): void {
    this.#refusedWrites.set(factId, { domain, code, ...(reason !== undefined ? { reason } : {}), commandId: keptEntry(row)!.request!.id })
  }

  #scheduleRequeue(): void {
    if (this.#requeueing !== null) return
    this.#requeueing = new Promise<void>(resolve => setTimeout(resolve, 0))
      .then(async () => { await this.#requeueNow() })
      .catch(() => undefined)
      .finally(() => { this.#requeueing = null })
  }

  /** Write again now what is due (tests, and before a sync pushes), and what a checkpoint of `before` would take the place of. */
  async writeLateAgain(before?: { readonly domain: string; readonly throughMs: number }): Promise<number> {
    await this.#requeueing
    return this.#requeueNow(before)
  }

  /**
   * Each write of this device that is due (`#againAt`) is signed again as a new entry with the same command id, dated now. Its
   * first entry stays refused (`late`, `limit`); `revisedWrite` names the new one. Returns how many it wrote.
   */
  async #requeueNow(before?: { readonly domain: string; readonly throughMs: number }): Promise<number> {
    this.#withdrawalOpen.clear()
    let written = 0, waiting = false
    const moved = new Set<string>(), superseded = new Set<string>(), behind = new Set<string>()
    // A restart enumerates stored entries by hash. Preserve the fold's original
    // order when assigning fresh times, or an older edit can overwrite a later one.
    const due = [...this.#ownUndecided.keys()].flatMap(d => this.#sweepOwnWrites(d, d === before?.domain ? before.throughMs : undefined)), swept = new Set(due.map(w => w.id))
    for (const { domain, factId: id, entry } of this.#pendingOutbox) if (!swept.has(id) && this.#madeWhileOut(domain, entry) && this.#againAt(domain, id) === 0) due.push({ domain, id, entry })
    const retries = due.map(({ id, domain, entry }) => ({ id, domain, t: this.#origins.get(id) ?? entry.head.at! }))
    retries.sort(compareAuthored)
    // Late writes that go without any later one are written together, in one step and with one fold: a device may be back with hundreds
    const alone = new Map<string, string[]>(), trials = new Map<string, LateTrial>()
    const write = async (domain: string, first: readonly string[], following: readonly OwnWrite[] = [], after: readonly OwnWrite[] = []): Promise<void> => {
      const wrote = await this.#writeAgain(domain, first, following, after)
      // Something changed since it was judged
      if (wrote < first.length + following.length) waiting = true
      if (wrote > 0) moved.add(domain)
      written += wrote
    }
    const writeAlone = async (domain: string): Promise<void> => {
      const ids = alone.get(domain)
      alone.delete(domain)
      if (ids !== undefined) await write(domain, ids)
    }
    for (const { id, domain } of retries) {
      // It goes with an earlier late write, or waits with it
      if (behind.has(id)) continue
      if (this.withdrawal(domain, id) === 'open') { this.#withdrawalOpen.set(id, domain); continue }
      let beside = trials.get(domain)
      if (beside === undefined) trials.set(domain, beside = { engine: null, entries: [] })
      const verdict = await this.#judgeLate(domain, id, beside)
      if (verdict.kind === 'gone') continue
      if (verdict.kind === 'stays') { this.#superseded.add(id); superseded.add(domain); continue }
      // What it rests on is still folding: again shortly
      if (verdict.kind === 'soon') { waiting = true; continue }
      for (const w of verdict.following) {
        behind.add(w.id)
        if (this.withdrawal(domain, w.id) === 'open') this.#withdrawalOpen.set(w.id, domain)
      }
      // Once its date is closed it is decided, also where nobody ever got it
      if (verdict.kind === 'waits') { const last = latestOut(verdict.following)!; this.#askThrough(domain, last.id, last.entry.head.at!); continue }
      if (verdict.following.length === 0) {
        const ids = alone.get(domain), entry = this.#entries.known.get(domain)?.get(id)
        if (ids === undefined) alone.set(domain, [id])
        else ids.push(id)
        if (entry !== undefined) beside.entries.push(entry)
        continue
      }
      await writeAlone(domain)
      await write(domain, [id], verdict.following, verdict.after)
      trials.delete(domain)
    }
    for (const domain of [...alone.keys()]) await writeAlone(domain)
    // One whose withdrawal is open waits for the authority's signers instead (`#decideAuthority`)
    if (waiting) this.#due.in('write again', 250, () => { this.#scheduleRequeue() })
    // Refused for good now: it shows no more, is counted, and its outcome reads as refused
    for (const domain of superseded) {
      this.#sweepOwnWrites(domain)
      await this.#rebuildDomainEngine(domain)
    }
    for (const domain of this.#domainSpecs.keys()) if (this.#releaseHeldBack(domain)) superseded.add(domain)
    if (moved.size + superseded.size > 0) this.#notifyChange([...new Set([...moved, ...superseded])])
    return written
  }

  /**
   * How often the voters left out this device's write `factId`, counting all its entries with that command id, and which of them did so every time. It is written
   * again each time (`writeLateAgain`). One that was only slow gets in soon. Voters who are enough to decide can keep it out for good, and
   * then its writer has to know who they are: nobody else will tell them.
   */
  leftOut(name: string, factId: string): { readonly times: number; readonly by: readonly PrincipalId[] } {
    const domain = this.domainOf(name)
    const command = this.#entries.known.get(domain)?.get(factId)?.request?.id, book = this.#votes.held(domain)
    let times = 0, by: PrincipalId[] = []
    if (command === undefined || book === undefined) return { times, by }
    for (const { factId: id, t } of this.#ownEntriesOf(command, domain)) {
      if (this.#decisions.get(domain)?.decisions.get(id) !== 'refused') continue
      const copies = this.#copiesOf(domain, [id]), without = book.voters().filter(voter => copies.some(copy => book.vote(voter, copy, t) === 'veto')) as PrincipalId[]
      by = times++ === 0 ? without : by.filter(voter => without.includes(voter))
    }
    return { times, by: by.sort() }
  }

  /**
   * The write that stands for this device's write `factId` now: one refused as late is written again as a new entry with
   * the same command id; the newest one, or undefined when it was not.
   */
  revisedWrite(factId: string): string | undefined {
    let domain: string | undefined, command: string | undefined, t = Number.NEGATIVE_INFINITY
    const refused = this.#refusedWrites.get(factId)
    if (refused !== undefined) { domain = refused.domain; command = refused.commandId }
    for (const [d, facts] of this.#entries.known) {
      const f = facts.get(factId)
      if (f !== undefined) { domain = d; command = f.request?.id; t = f.head.at! }
    }
    if (domain === undefined || command === undefined) return undefined
    let newest: { readonly factId: string; readonly t: number } | undefined
    for (const f of this.#ownEntriesOf(command, domain)) if (f.factId !== factId && f.t > t && (newest === undefined || f.t > newest.t)) newest = f
    return newest?.factId
  }

  /** Whether this device's write `factId` is still to be written again (`#againAt`). */
  requeuePending(factId: string): boolean {
    for (const [domain, ids] of this.#ownUndecided) if (ids.has(factId) && this.#againAt(domain, factId) !== null) return true
    return false
  }

  /** An entry of `domain` this device holds, by id. */
  knownFact(name: string, factId: string): LogEntry | undefined {
    const domain = this.domainOf(name)
    return this.#entries.known.get(domain)?.get(factId)
  }

  /** What the rules held here, and the votes on them, were when they were decided last. */
  #rulesDecided = ''
  #rulesNow(): string { return `${this.#authorityView?.version}/${this.#votes.held(AUTHORITY_DOMAIN)?.version}` }

  #decideAuthority(): DomainDecisions | null {
    const view = this.#authorityView
    if (view === null || this.#finalityBindings(AUTHORITY_DOMAIN).length === 0) return null
    if (this.#rulesOrdered()) return this.#rules === null ? this.#onceOrdered(AUTHORITY_DOMAIN) : this.#decideOrderedRules(view, this.#rules)
    const book = this.#votes.book(AUTHORITY_DOMAIN)
    const base = this.#checkpointBases.get(AUTHORITY_DOMAIN), floor = base?.throughMs ?? Number.NEGATIVE_INFINITY
    const facts: HeldFact[] = [...view.entries()]
      .filter(([, entry]) => entry.head.at! > floor)
      .map(([id, entry]) => ({ id, copies: [id], t: entry.head.at! }))
    // Read each round: a refused rotation or step takes its segment with it
    const bindingsNow = () => lasting(this.#finalityBindings(AUTHORITY_DOMAIN)), endsNow = () => endsIn(this.#finalityBindings(AUTHORITY_DOMAIN))
    const segmentsOf = (policy: ResolvedSettlement, there = endsNow()) => view.signerSegments(policy, base === undefined ? Number.NEGATIVE_INFINITY : base.throughMs + 1, there)
    const input = (bindings: readonly FinalitySegment[], votes: VoteBook, facts: readonly HeldFact[], settled: Settled | null) => {
      const over = settled === null ? [] : facts.filter(f => f.t <= settled.throughMs), from = Math.max(floor, settled?.throughMs ?? Number.NEGATIVE_INFINITY)
      return { over, of: {
        resolve: this.#registryOf(AUTHORITY_DOMAIN),
        bindings, isAuthority: true, authorityFinal: Number.POSITIVE_INFINITY, held: facts, seed: () => votes.evidence(), segmentsOf, commit: false,
        ...(Number.isFinite(from) ? { floor: from } : {}),
        ...(over.length > 0 ? { excluded: new Set(over.map(f => f.id)) } : {}),
        genesisMs: this.#genesis.createdAtMs,
      } }
    }
    const heldFor = (bindings: readonly FinalitySegment[], votes: VoteBook, facts: readonly HeldFact[], finalThroughMs: number | null): HeldNow => ({
      ...this.#heldForClosings(facts, base?.throughMs), votes, stretches: this.#stretches(AUTHORITY_DOMAIN, bindings, segmentsOf), signersKnownThrough: Number.POSITIVE_INFINITY, finalThroughMs,
      untilIf: (from, span, taken) => this.#authorityUntil(view, segmentsOf, from, facts.filter(f => f.t > span.afterMs && f.t <= span.throughMs && !taken.includes(f.id)).map(f => f.id)),
    })
    const endsSettled = () => {
      const bindings = bindingsNow(), ends = endsNow()
      this.#endsMoved(AUTHORITY_DOMAIN, AUTHORITY_DOMAIN, ends)
      return this.#decideEnds(AUTHORITY_DOMAIN, AUTHORITY_DOMAIN, bindings, ends, floor, segmentsOf, (name, end, said, before) => {
        const those = upTo(bindings, end), there = facts.filter(f => f.t <= end.throughMs)
        const votes = (settled: Settled | null): DomainDecisions => {
          const all = laterOf(before, settled), { over, of } = input(those, said, there, all), trial = this.#verifiers.decide(name, of)
          return all === null ? trial : withSettled(trial, all, over)
        }
        return (this.#closes(those) ? this.#members.for(AUTHORITY_DOMAIN) : null)?.closings.decide(AUTHORITY_DOMAIN, name, votes, finalThroughMs => heldFor(those, said, there, finalThroughMs), said) ?? votes(null)
      })
    }
    const byVotes = (settled: Settled | null): DomainDecisions => {
      // Each round is a trial: a refused entry leaving the fold changes the signer sets after it, so
      // only the last round's decisions are applied
      let last: { readonly over: readonly HeldFact[]; readonly settled: Settled | null } = { over: [], settled: null }
      for (let round = 0; round < 8; round++) {
        const ends = endsSettled(), all = laterOf(ends.settled, settled)
        if (ends.open) {
          const decided = openAfter(ends.settled, facts)
          if (view.exclude(refusedIn(decided))) { this.#dropFolds(); continue }
          return decided
        }
        const { over, of } = input(bindingsNow(), book, facts, all), trial = this.#verifiers.decide(AUTHORITY_DOMAIN, of)
        last = { over, settled: all }
        if (!view.exclude(refusedIn(all === null ? trial : withSettled(trial, all, over)))) break
        this.#dropFolds()
      }
      const committed = this.#verifiers.commit(AUTHORITY_DOMAIN, facts)
      return last.settled === null ? committed : withSettled(committed, last.settled, last.over)
    }
    // Only the fixpoint's cut counts towards the ratchet
    const decided = () => (this.#closes(bindingsNow()) ? this.#members.for(AUTHORITY_DOMAIN) : null)?.closings.decide(AUTHORITY_DOMAIN, AUTHORITY_DOMAIN, byVotes, finalThroughMs => heldFor(bindingsNow(), book, facts, finalThroughMs)) ?? byVotes(null)
    this.#letStepsIn(view, book)
    let committed = decided()
    // The votes that came with a step may refuse it only now
    if (this.#letStepsIn(view, book)) committed = decided()
    const finalThroughMs = base !== undefined && (committed.finalThroughMs === null || committed.finalThroughMs < base.throughMs)
      ? base.throughMs : committed.finalThroughMs
    return this.#rulesAre({ ...committed, finalThroughMs })
  }

  /** The rules are decided this far. */
  #rulesAre(decided: DomainDecisions): DomainDecisions {
    // Once, after the last round: a trial round's exclusions are not the fold
    this.#settleStartedKeys()
    const result = this.#ratchet(AUTHORITY_DOMAIN, decided)
    this.#decisions.set(AUTHORITY_DOMAIN, result)
    this.#rulesDecided = this.#rulesNow()
    this.#settleChanges()
    if ([...this.#withdrawalOpen].some(([id, domain]) => this.withdrawal(domain, id) !== 'open')) this.#scheduleRequeue()
    return result
  }

  /** The rules as far as whoever orders them has placed their changes (`OrderedRules`). */
  #decideOrderedRules(view: LogAuthorityView, rules: OrderedRules): DomainDecisions | null {
    const { refolds } = view, record = rules.decide(this.#inLane(AUTHORITY_DOMAIN), this.identity.id)
    // A change counts from another place than was thought
    if (view.refolds !== refolds) this.#dropFolds()
    this.#judgeWaiting(AUTHORITY_DOMAIN)
    const decided = this.#rulesAre(record)
    this.#sequenceMoved(AUTHORITY_DOMAIN)
    return decided
  }

  /** Which steps that were refused as late were looked at, and by which votes and entries. */
  #stepsLookedAt = ''
  /**
   * Whoever votes after a step that names where the authority goes on decides about that step too. Those before it may have closed its time without it, and
   * a stolen key certainly would. So one that they refused counts, with all it rests on, until its own voters say otherwise. Whether it is in now.
   */
  #letStepsIn(view: LogAuthorityView, book: VoteBook): boolean {
    const { excluded } = view
    if (excluded.size === 0) return false
    const entries = view.entries(), steps = [...excluded].filter(id => entries.get(id)?.says.some(a => a.relation === 'signers_ask' || a.relation === 'signers_say') === true)
    const key = steps.length === 0 ? '' : `${steps.sort().join()}/${book.version}/${view.size}`
    if (key === this.#stepsLookedAt) return false
    this.#stepsLookedAt = key
    if (steps.length === 0) return false
    const names = () => endsIn(this.#finalityBindings(AUTHORITY_DOMAIN)).map(end => nameOfEnd('', end)).join(), before = names()
    view.exclude(new Set())
    if (names() === before) { view.exclude(excluded); return false }
    this.#dropFolds()
    return true
  }

  /** Forget what was decided under `name`: it is decided again from the first vote on. */
  #forgetDecided(name: string): void {
    this.#verifiers.forget(name)
    this.#members.on?.closings.restart(name)
    this.#members.on?.places.restart(name)
  }

  /** Whether some policy here reckons with voters that lie. Only then can votes leave something open that a closing settles. */
  #closes(bindings: readonly { readonly verifier: VerifierBinding }[]): boolean {
    return bindings.some(b => reckonsWithLiars(settlementOf(b.verifier)))
  }

  /** The stretches of time with the same voters under the same policy, as far as the standard program decides them. */
  #stretches(domain: string, bindings: readonly { readonly from: number; readonly verifier: VerifierBinding }[], segmentsOf: (policy: ResolvedSettlement) => readonly SignerSegment[]): Stretch[] {
    const standard = bindings.map(({ from, verifier }) => ({ from, policy: this.#registryOf(domain)(verifier.verifier, from)?.ref === ANCHOR_QUORUM_PROGRAM.ref ? settlementOf(verifier) : null }))
    return stretchesOf(standard, segmentsOf, this.#genesis.createdAtMs)
  }

  #heldForClosings(facts: readonly HeldFact[], startedAt: number | undefined): Pick<HeldNow, 'genesisMs' | 'timeOf' | 'dateOf' | 'startedAt'> {
    let byCopy: Map<string, number> | null = null, byId: Map<string, number> | null = null
    return {
      genesisMs: this.#genesis.createdAtMs, ...(startedAt !== undefined ? { startedAt } : {}),
      timeOf: copy => (byCopy ??= new Map(facts.flatMap(f => f.copies.map(c => [c, f.t] as const)))).get(copy),
      dateOf: id => (byId ??= new Map(facts.map(f => [f.id, f.t]))).get(id),
    }
  }

  /** Through which time those have the say who vote on the authority from `from` on, with these facts out as well. */
  #authorityUntil(view: LogAuthorityView, segmentsOf: (policy: ResolvedSettlement) => readonly SignerSegment[], from: number, out: readonly string[]): number {
    const before = view.excluded
    view.exclude(new Set([...before, ...out]))
    try { return this.#stretches(AUTHORITY_DOMAIN, this.#finalityBindings(AUTHORITY_DOMAIN), segmentsOf).find(s => s.from === from)?.untilMs ?? from - 1 } finally { view.exclude(before) }
  }

  /** An entry's standing here: final, accepted (inclusion certain), provisional, refused (`refusalOf` says why) or unknown. */
  factStatus(name: string, factId: string, votesOnly = false): FactStatus {
    const domain = this.domainOf(name)
    if (this.#settledFactIds.get(domain)?.has(factId) === true) return 'final'
    if (this.withdrawal(domain, factId) === 'final') return 'refused'
    const known = this.#held(domain)?.has(factId) === true
    const decided = this.#workedOut(domain), decision = decided?.decisions.get(factId)
    if (decision === 'refused') return 'refused'
    if (!known) return 'unknown'
    if (domain === AUTHORITY_DOMAIN) {
      const entry = this.#authorityView!.entries().get(factId)!
      const through = decided?.finalThroughMs ?? null
      if (decision === 'accepted' && through !== null && entry.head.at! <= through) return 'final'
    }
    // Voted for, but the fold here stopped before it: its outcome isn't known, and nothing shows it
    const base: FactStatus = decision === 'accepted' && !(this.#interrupted.has(domain) && this.#engines.get(domain)?.ahead.getOutcome(factId, 0) === undefined) ? 'accepted' : 'provisional'
    const tag = votesOnly ? undefined : this.#members.on?.tags.confirmed(domain, factId)
    return tag === 'final' || tag === 'refused' ? tag : tag === 'accepted' && base === 'provisional' ? 'accepted' : base
  }

  /**
   * Whether the effect an entry has here stays, so that an app may say it is done. What is final lasts. In a domain that settles each topic by itself an
   * entry often lasts long before that, about one exchange after it was written (`SessionPlaces.lasting`). Elsewhere `accepted` says only that it counts.
   */
  lasts(name: string, factId: string): boolean {
    const domain = this.domainOf(name)
    const status = this.factStatus(domain, factId)
    if (status !== 'accepted') return status === 'final'
    return this.#byTopic(domain) && this.#members.on?.places.lasting(domain, factId, this.#foldMoves.get(domain)?.count ?? 0, id => {
      const engine = this.#engines.get(domain)?.ahead, entry = this.#entries.known.get(domain)?.get(id)
      return engine !== undefined && entry !== undefined && entry.commands.every((_, i) => engine.getOutcome(id, i)?.status === 'accepted')
    }) === true
  }

  /** How many entries this device holds in `domain` that are neither final nor refused. */
  unfinalFacts(name = ROOT_TOPIC): number {
    const domain = this.domainOf(name)
    let n = 0
    const ids = this.#held(domain)?.keys() ?? []
    for (const id of ids) {
      const status = this.factStatus(domain, id)
      if (status !== 'final' && status !== 'refused') n++
    }
    return n
  }

  /**
   * Whether nothing this device holds of `domain` is open: every entry is final or refused, everything shows it,
   * and no write of this device waits to go out or to be written anew.
   */
  settled(name = ROOT_TOPIC): boolean {
    const domain = this.domainOf(name)
    return this.unfinalFacts(domain) === 0 && !this.hasOwnUndecided(domain)
  }

  /** Whether this device holds any entry of `domain` (the authority domain included). */
  holdsFacts(name = ROOT_TOPIC): boolean {
    const domain = this.domainOf(name)
    return ((domain === AUTHORITY_DOMAIN ? this.#authorityView : this.#entries.known.get(domain))?.size ?? 0) > 0
  }

  /**
   * What a read of `domain` rests on now (`LogReadView.evidenceForDomain`): the live fold's final
   * and provisional entries, the decisions and the checkpoint base. Reports what `factStatus` and
   * `finality` report: `final` is `finality(domain).finalCount`, `refused` its `refused`.
   */
  readEvidence(name = ROOT_TOPIC): DomainReadEvidence {
    const domain = this.domainOf(name)
    return this.#evidenceOf(domain, this.#shownFolds.get(domain) ?? NOTHING_FOLDED, this.#refusedCount(domain))
  }

  /** `readEvidence` of each domain a snapshot shows (`captureSnapshot`), in domain order. */
  readEvidenceAll(): readonly DomainReadEvidence[] {
    return [...this.#engines.keys()].sort().map(d => this.readEvidence(d))
  }

  // A state this device folded itself is no other's word: only a published one is trusted
  #evidenceOf(domain: string, folded: Pick<FoldedCut, 'settledCount' | 'provisional' | 'decided'>, refused: number): DomainReadEvidence {
    const base = this.#publishedBase(domain)
    const provisional = folded.provisional.length
    return {
      domain,
      ordering: {
        state: provisional > 0 ? 'provisional' : 'final',
        finalThroughMs: folded.decided?.finalThroughMs ?? null,
        final: (this.#checkpointBases.get(domain)?.log.count ?? 0) + folded.settledCount,
        provisional,
        refused,
        ...(cut => cut === undefined || cut.height === 0 ? {} : { sequence: { height: cut.height, head: cut.head } })(this.#laneRecord(domain)?.chain),
      },
      computation: base === undefined ? { kind: 'local-replay' }
        : { kind: 'checkpoint-trusted', throughMs: base.throughMs, stateRoot: base.stateRoot, entryCount: base.log.count },
      availability: this.#at.prunedBehind.has(domain) ? { kind: 'pruned' }
        : base === undefined ? { kind: 'history-complete' } : { kind: 'checkpoint', throughMs: base.throughMs },
    }
  }

  /** Refused entries per decision record: a record is never changed in place, so each is counted once. */
  readonly #refusedCounts = new WeakMap<ReadonlyMap<string, FactDecision>, number>()

  #refusedCount(domain: string): number {
    const decisions = this.#workedOut(domain)?.decisions
    if (decisions === undefined) return 0
    let n = this.#refusedCounts.get(decisions)
    if (n === undefined) {
      n = 0
      for (const d of decisions.values()) if (d === 'refused') n++
      this.#refusedCounts.set(decisions, n)
    }
    return n
  }

  /**
   * Each domain's read evidence as last announced: a fold that moves it announces a change even when
   * the state did not change. Provisional entries come and go with the state, which announces itself.
   */
  readonly #evidenceAnnounced = new Map<string, string>()

  #evidenceMoved(domain: string): boolean {
    const { ordering: { finalThroughMs, final, refused, sequence }, computation, availability } = this.readEvidence(domain)
    const key = JSON.stringify([finalThroughMs, final, refused, computation, availability, sequence?.head ?? this.#start(domain)?.atMs, sequence !== undefined && this.#laneRecord(domain)?.waiting?.kind === 'back'])
    if (this.#evidenceAnnounced.get(domain) === key) return false
    this.#evidenceAnnounced.set(domain, key)
    return true
  }

  /** A domain's finality as this replica sees it. */
  finality(name = ROOT_TOPIC): DomainFinality {
    const domain = this.domainOf(name)
    const policy = this.#settlement(domain)
    const decided = this.#workedOut(domain)
    const view = this.#authorityView
    const at = (decided?.finalThroughMs ?? Number.NEGATIVE_INFINITY) + 1
    // Undecided yet, or decided behind where the authority starts here: who signs now
    const segments = policy === null ? [] : view?.signerSegments(policy, Number.POSITIVE_INFINITY, endsIn(this.#finalityBindings(domain))) ?? staticSignerSegments(policy)
    let signers: readonly PrincipalId[] = []
    for (const s of segments) if (s.from <= at) signers = s.signers
    const start = this.#start(domain)
    return {
      domain,
      policy,
      finalThroughMs: decided?.finalThroughMs ?? start?.throughMs ?? null,
      finalCount: domain === AUTHORITY_DOMAIN
        ? (this.#checkpointBases.get(AUTHORITY_DOMAIN)?.authority?.entryCount ?? 0) + [...(decided?.decisions ?? [])].filter(([, d]) => d === 'accepted').length
        : (this.#checkpointBases.get(domain)?.log.count ?? 0) + (this.#settledFactIds.get(domain)?.size ?? 0),
      signers,
      waitingOn: decided?.waitingOn ?? signers,
      ...(domain !== AUTHORITY_DOMAIN && this.#lacksHistory(domain) !== null ? { lacking: 'authority-history' as const } : {}),
      refused: this.#refusedCount(domain),
      forks: this.#votes.held(domain)?.forks ?? [],
      ...(lane => lane === undefined ? {} : { sequence: {
        height: lane.chain.height, head: lane.chain.head, policy: lane.policy ?? this.#sequencePolicy(domain),
        atMs: lane.chain.height === 0 ? start?.atMs ?? null : lane.chain.atMs, authorityMs: lane.chain.height === 0 ? start?.atMs ?? null : lane.chain.authorityMs,
        waiting: this.#certifiesBlind(domain) ? { kind: 'key' } : this.#lacksAppState(domain, lane) ?? lane.waiting, conflicts: lane.conflicts,
      } })(this.#laneRecord(domain)),
    }
  }

  // --- Certificates of the `settled-sequence` lane ---

  /** The certificates this device holds for `domain`, by height. */
  sequenceCertificates(name = ROOT_TOPIC): readonly SequenceCertificate[] {
    const domain = this.domainOf(name)
    return this.#laneRuntime?.runtime.certificates(domain) ?? []
  }

  /** How far the certificates held for `domain` reach without a gap: what a replica tells another to get the ones after. */
  certificateReach(domain: string): ChainEnd {
    return this.#laneRuntime?.runtime.reach(domain) ?? { height: 0, head: sequenceGenesisHead(this.logId, domain) }
  }

  /** What to name to a replica whose certificates reach `theirs`, to get the rest of its chain, once it was asked past `asked` (`SequenceRuntime.lacks`); null if nothing of it is missing here. */
  certificatesLacked(domain: string, theirs: ChainEnd, asked: number): ChainEnd | null {
    const runtime = this.#laneRuntime?.runtime, below = runtime?.lacks(domain, theirs, asked) ?? null
    return below === null ? null : runtime!.settledAt(domain, below)
  }

  /** The certificates a replica whose chain reaches `from` lacks, with those that contradict one another. */
  certificatesAfter(domain: string, from: ChainEnd): readonly { readonly digest: string; readonly certificate: SequenceCertificate }[] {
    return this.#laneRuntime?.runtime.after(domain, from) ?? []
  }

  /** Whether `domain` is, or was, on the `settled-sequence` lane (its certificates are reconciled). */
  onSequenceLane(name = ROOT_TOPIC): boolean {
    const domain = this.domainOf(name)
    return this.#laneSegments(domain) !== null
  }

  /**
   * Take certificates from any source: a sequencer or a committee driver of this device, a peer, the
   * service, a file. Each is judged by its domain's verifier and never trusted for where it came
   * from; what they settle is decided and folded. `accepted` are the batch digests held now,
   * `rejected` counts those no verifier would ever take; one no binding known here certifies is
   * neither (a rotation this device has not read may name its members).
   */
  async ingestCertificates(certificates: readonly SequenceCertificate[], from?: object): Promise<{ readonly accepted: readonly string[]; readonly rejected: number }> {
    this.#assertOpen()
    const accepted: string[] = []
    let rejected = 0
    const changed = new Set<string>()
    for (const c of certificates) {
      if (certificateProblem(c) !== null || c.logId !== this.logId || !this.#hasBatches(c.domain)) { rejected++; continue }
      if (c.batch.atMs > this.#now() + (this.#sequencePolicy(c.domain)?.maxFutureSkewMs ?? DEFAULT_SETTLEMENT.maxFutureSkewMs)) {
        if (this.#futureCertificates.length < MAX_FUTURE_CERTIFICATES) this.#futureCertificates.push(c)
        continue
      }
      await this.#readyOrders()
      const result = await this.#lanes.runtime.take(c, this.#laneBindings(c.domain))
      if (result === 'invalid') { rejected++; continue }
      if (result === 'unjudged') continue
      accepted.push(sequenceBatchDigest(c.logId, c.domain, c.batch))
      if (result === 'known') continue
      this.#keepCertificate(c)
      changed.add(c.domain)
    }
    if (changed.size > 0) {
      this.#emitEvidence([...changed], from)
      this.#trialsHere?.decided(changed)
      await this.#refold(changed)
      for (const domain of changed) this.#askAgain(domain)
      this.#trialsHere?.offersMeetBatch(changed)
      if (from !== undefined) this.#linkNewsAt = Date.now()
    }
    return { accepted, rejected }
  }

  // --- When another orderer goes on from before what is final here ---

  readonly #gatherMs: number
  /**
   * Whether this device votes while it is there, where a log's members do. Switched off, it doesn't answer the next call, and so votes no more from the period after it on. Until then
   * it does, as the others count on it. Closing the session is always possible too: then they wait for it until the period ends.
   */
  validates: boolean
  readonly #contactClock = new ContactClock()
  /** By domain and fact: what was final here and is so no more, until this device's person has seen it. */
  readonly #givenUp = new Map<string, Map<string, GivenUp>>()
  readonly #givenUpListeners = new Set<(entries: readonly GivenUp[]) => void>()

  /** Somebody answered this device or sent it something: the service, or a peer over a link. */
  heardFrom(): void {
    const time = this.#contactClock.contact(this.#now(), this.#authorityView?.latest().registers.signers.waitMs ?? USUAL_WAIT_MS)
    if (time !== null) this.#store?.putContactTime(time)
  }

  /** For how much longer in touch (ms) this device would still give `batch` up by itself, by the waiting time of the log's signers when it was made; 0: its person says. */
  #settledFor(batch: HeldSince): number {
    const view = this.#authorityView
    if (view === null) return 0
    const { waitMs } = view.registersAt(Math.max(batch.authorityMs, view.startsAtMs)).signers
    return Math.max(0, waitMs - this.#contactClock.heldMs(batch.since))
  }

  #batchesGivenUp(domain: string, batches: readonly SettledBatch[], endMs: number): void {
    // Whoever went by the rules past their new end does so no more
    if (domain === AUTHORITY_DOMAIN) for (const d of this.#domainSpecs.keys()) {
      const { runtime } = this.#lanes
      if (runtime.has(d) && runtime.position(d).chain.authorityMs > endMs) runtime.startAt(d, runtime.base(d))
      if ((this.#cutReached.get(d) ?? Number.NEGATIVE_INFINITY) > endMs) this.#goesBack(d, endMs, this.#now())
    }
    // The cut goes back with them, and the state is folded again from what stays
    this.#cutReached.delete(domain)
    this.#decisions.delete(domain)
    const entries = this.#noteGivenUp(domain, batches)
    this.#store?.putGivenUp(domain, batches.map(b => b.height), entries)
    if (entries.length > 0) queueMicrotask(() => { this.#tellGivenUp(entries) })
  }

  #tellGivenUp(entries: readonly GivenUp[]): void {
    for (const listener of [...this.#givenUpListeners]) {
      try { listener(entries) } catch { /* A listener's failure is its own */ }
    }
  }

  readonly #startingOver = new Set<string>()
  /** By domain and head: the checkpoints this device left, since the chain goes on from before them. */
  readonly #leftBases = new Set<string>()

  /** Since when this device has had what it holds of `domain`: a checkpoint it installs now stands for all of that. */
  #baseSince(domain: string): Since {
    return this.#checkpointBases.get(domain)?.since ?? this.#laneRuntime?.runtime.settledAbove(domain, 0)[0]?.since ?? this.#contactClock.since(this.#now())
  }

  /**
   * The next orderer goes on from before the checkpoint `domain` started at here, and this device follows: the domain is read again from
   * its start. If the service keeps no history that old, it starts from a checkpoint of the chain that counts now (`prunedBehind`).
   */
  async #startOver(domain: string): Promise<void> {
    const base = this.#checkpointBases.get(domain)
    const chain = base?.log.chain ?? null
    if (base === undefined || chain === null || this.#closing !== null) return
    this.#startingOver.add(domain)
    try {
      // Past a state of its own fold, all of it is in this device's store: from the published one on, the batches there go back one by one
      if (this.#startedOwn.has(domain)) {
        const { runtime } = this.#lanes, follows = runtime.follows(domain)
        await this.#withDomainLock(domain, async () => {
          await this.#foldAnew(domain)
          if (!follows) return
          runtime.follow(domain)
          await this.#rebuildDomainEngineNow(domain)
        })
        this.#notifyChange([domain])
        return
      }
      await this.#withDomainLock(domain, async () => {
        const { height, head } = chain, settled = [...base.log.settled].sort(([a, t], [b, u]) => t - u || (a < b ? -1 : 1)).map(([id]) => id)
        this.#leftBases.add(`${domain}\0${head}`)
        const entries = this.#noteGivenUp(domain, [{ height, order: settled, since: base.since ?? this.#contactClock.since(this.#now()) }, ...this.#lanes.runtime.settledAbove(domain, 0)])
        this.#store?.putGivenUp(domain, [], entries)
        this.#dropFolds(domain)
        this.#foldSnapshots.delete(domain)
        this.#store?.dropFoldSnapshot(domain)
        this.#dropBase(domain)
      })
      // Out of the service's reach, peers may have it all: the next pull reads it from the start
      if (this.host !== null) await this.#pullDomain(domain).catch(() => { this.#rereading.delete(domain) })
      await this.#rebuildDomainEngine(domain)
      this.#notifyChange([domain])
      const gone = this.givenUp(domain)
      if (gone.length > 0) this.#tellGivenUp(gone)
    } finally { this.#startingOver.delete(domain) }
  }

  #noteGivenUp(domain: string, batches: readonly Pick<SettledBatch, 'height' | 'order' | 'since'>[]): readonly GivenUp[] {
    const step = this.#authorityView!.latest().registers.signers.step, givenUpMs = this.#now()
    let kept = this.#givenUp.get(domain)
    if (kept === undefined) this.#givenUp.set(domain, kept = new Map<string, GivenUp>())
    const entries: GivenUp[] = []
    for (const { height, order, since } of batches) for (const [place, factId] of order.entries()) {
      // One that is given up twice was final since the first time
      const entry: GivenUp = { domain, factId, height, place, finalMs: kept.get(factId)?.finalMs ?? since.atMs, givenUpMs, step: { number: step.number, hash: step.hash } }
      kept.set(factId, entry)
      entries.push(entry)
      // Its own are looked after again until they are decided: one that comes too late now is written again
      const origin = this.#origins.get(factId)
      if (origin !== undefined) this.#noteOwnWrite(domain, factId, origin)
    }
    return entries
  }

  #restoreOrderChanges(time: ContactTime | null, givenUp: readonly GivenUp[]): void {
    if (time !== null) this.#contactClock.take(time)
    for (const e of givenUp) {
      let kept = this.#givenUp.get(e.domain)
      if (kept === undefined) this.#givenUp.set(e.domain, kept = new Map<string, GivenUp>())
      if (!kept.has(e.factId)) kept.set(e.factId, e)
    }
  }

  /**
   * The entries of `domain` that were final here and fell away when another orderer went on from before them, in their old
   * order, each with what has become of it (of the one written in its place, `again`, where this device had to). They stay on this list until `acknowledgeGivenUp`: whoever saw them as
   * final has to be told.
   */
  givenUp(name = ROOT_TOPIC): readonly (GivenUp & { readonly status: FactStatus; readonly again?: string })[] {
    const domain = this.domainOf(name)
    const kept = this.#givenUp.get(domain), last = this.#authorityView?.latest().registers.signers.step
    if (kept === undefined || last === undefined || this.#laneRuntime === null) return []
    const { runtime } = this.#lanes, known = this.#held(domain), under = new Set(this.#laneBindings(domain).filter(b => sameStep(b.step, last)).map(this.#lanes.refOf))
    // What a checkpoint stood for and is still final below the last step never fell away
    const stayed = (id: string) => { const ref = runtime.settledUnder(domain, id); return ref !== undefined && !under.has(ref) }
    return [...kept.values()].filter(e => known?.has(e.factId) === true && !stayed(e.factId)).sort((a, b) => a.height - b.height || a.place - b.place).map(e => {
      let now = e.factId
      for (let next = this.revisedWrite(now); next !== undefined && next !== now; next = this.revisedWrite(now)) now = next
      return { ...e, status: this.factStatus(domain, now), ...(now !== e.factId ? { again: now } : {}) }
    })
  }

  /** The entry `factId` of `domain`, if this device wrote it and holds it. */
  ownEntry(name: string, factId: string): LogEntry | null {
    const domain = this.domainOf(name)
    const entry = this.#entries.known.get(domain)?.get(factId)
    return entry?.by === this.identity.id ? entry : null
  }

  /** This device's person has seen these (all of `domain`, unless named). */
  acknowledgeGivenUp(name = ROOT_TOPIC, factIds?: readonly string[]): void {
    const domain = this.domainOf(name)
    const kept = this.#givenUp.get(domain)
    for (const id of factIds ?? [...kept?.keys() ?? []]) if (kept?.delete(id) === true) this.#store?.dropGivenUp(domain, id)
  }

  /** Call `listener` with the entries that fall away, whenever some do. */
  onGivenUp(listener: (entries: readonly GivenUp[]) => void): () => void {
    this.#assertOpen()
    this.#givenUpListeners.add(listener)
    return () => { this.#givenUpListeners.delete(listener) }
  }

  /**
   * What this device would give up if it followed `domain`'s next orderer, who goes on from before what has been final here for
   * longer than the log's waiting time. Only its person can say so (`followOrderer`): somebody with the owner's keys may be taking back
   * what was paid long ago. Null while there is nothing to decide. `earlier`: more than these are missing, from before the checkpoint this device
   * started at, so it can't name them.
   */
  ordererToFollow(name = ROOT_TOPIC): { readonly height: number; readonly step: StepName; readonly earlier: boolean; readonly entries: readonly { readonly factId: string; readonly finalMs: number }[] } | null {
    const domain = this.domainOf(name), lane = this.#laneRecord(domain)
    if (lane?.waiting?.kind !== 'back') return null
    const { height } = lane.waiting, { number, hash } = this.#authorityView!.latest().registers.signers.step
    return { height, step: { number, hash }, earlier: height < this.#lanes.runtime.base(domain).chain.height, entries: this.#lanes.runtime.settledAbove(domain, height).flatMap(b => b.order.map(factId => ({ factId, finalMs: b.since.atMs }))) }
  }

  /** This device's person says to go on with the next orderer (`ordererToFollow`). What falls away is entered again where it still counts. */
  async followOrderer(name = ROOT_TOPIC): Promise<void> {
    const domain = this.domainOf(name)
    this.#assertOpen()
    if (this.ordererToFollow(domain) === null) throw new Error(`NO_ORDERER_TO_FOLLOW: ${domain}`)
    this.#lanes.runtime.follow(domain)
    await this.#refold([domain])
  }

  /** For how much longer in touch (ms) a final entry could still be given up here with nobody asked; null for one that no batch settled past this device's start. */
  settledFor(domain: string, factId: string): number | null {
    const batch = this.#laneRuntime?.runtime.settledAbove(domain, 0).findLast(b => b.order.includes(factId))
    return batch === undefined ? null : this.#settledFor(batch)
  }

  // --- Making batches ---

  #orderingLoad: Promise<SessionOrdering> | null = null
  /** How this device orders and votes on batches, once loaded. */
  #orderingHere: SessionOrdering | null = null
  #ordering(): Promise<SessionOrdering> {
    return this.#orderingLoad ??= ordering().then(({ SessionOrdering }) => this.#orderingHere = new SessionOrdering(this.#orderingAccess))
  }

  /** This device's side of `domain` for a committee driver (`joinCommittee`). */
  async sequenceHost(name = ROOT_TOPIC): Promise<SequenceHost> {
    const domain = this.domainOf(name)
    const here = await this.#ordering()
    this.#assertOpen()
    return here.sequenceHost(domain)
  }

  /**
   * Settle what is due in the domains this device sequences, one batch each. A batch is on this
   * device's disk before anyone else sees it, and with a service none is signed before the service's
   * certificates were read: a device whose store was lost goes on after the last height it used.
   */
  async publishBatches(): Promise<readonly SequenceCertificate[]> {
    this.#assertOpen()
    return this.orderingKey === null ? [] : (await this.#ordering()).publishBatches()
  }

  /** Ask the host for `domain`'s state (`attachAppState`), unless it is known. */
  #askAppState(domain: string): void {
    this.#ordering().then(here => this.#closing === null ? here.askAppState(domain) : undefined).catch(reportFault)
  }

  /** When this device next owes a batch as a sequencer (its clock), or null. */
  #nextBatchDueAt(): number | null {
    if (this.orderingKey === null || !this.#allDomains().some(domain => this.#sequences(domain) !== null)) return null
    // Whoever comes to publish loads what knows it
    return this.#orderingHere === null ? this.#now() : this.#orderingHere.nextBatchDueAt()
  }

  /** The epoch of `group` with this number, as the log is now. */
  #epochNumbered(group: string, number: number): string | undefined { return epochsByNumber(this.#authorityView?.latest().registers.groups.get(group)).get(number) }

  /** Since when this session holds a group key (`group@epoch`). */
  readonly #keyHeldSince = new Map<string, number>()

  /** The log's service as a place for its content. */
  readonly #servicePlace: ContentPlace = {
    held: async hashes => {
      const { host } = this
      if (host === null || !this.#online) return null
      const parts = Array.from({ length: Math.ceil(hashes.length / LOG_SERVICE_HOLDS_CONTENT_HASHES) }, (_, i) => hashes.slice(i * LOG_SERVICE_HOLDS_CONTENT_HASHES, (i + 1) * LOG_SERVICE_HOLDS_CONTENT_HASHES))
      return new Set((await Promise.all(parts.map(part => host.holdsContent(this.logId, publicNames(part))))).flatMap(answer => answer.held))
    },
    put: roots => this.publishContent(roots),
  }
  /** Where this log's content lies: whatever answers `held` can stand here. */
  readonly #contentPlaces: readonly ContentPlace[] = [this.#servicePlace]

  /** The declared content this device holds, and looks for, of the entries it may have to order or vote for. */
  readonly #declaredContent = new DeclaredContent({
    cas: () => this.#modulePrograms?.options.cas,
    fetch: async (roots, signal) => {
      // On a page once it is open, and then behind everything else it loads
      if (this.host !== null && this.#idle !== null) await new Promise<void>(resolve => { const idle = this.prefetch(roots, { priority: 'idle' }); if (idle.onRelease === undefined) resolve(); else idle.onRelease(resolve) })
      await this.fetchContent(roots, undefined, { signal, isPublic: true })
    },
    places: () => this.#contentPlaces,
    turn: (domain, id) => {
      const [me, signers] = this.#signersNow(domain), at = signers.indexOf(me)
      return at < 0 ? signers.length : (at + signers.length - Number.parseInt(id.slice(0, 8), 16) % signers.length) % signers.length
    },
    came: domain => {
      if (this.#closing !== null) return
      this.#retries.lift(domain)
      this.#sequenceMoved(domain, 'content')
    },
  })

  /** This device's name among those who vote on `domain` or order it now, and all of them in one order. */
  #signersNow(domain: string): readonly [string, readonly string[]] {
    const order = this.#sequencePolicy(domain), policy = this.#settlement(domain)
    if (order !== null) return [this.orderingKey?.publicKeyHex ?? '', sequenceMembers(order).map(m => m.key).sort()]
    if (policy === null) return ['', []]
    const segments = this.#authorityView?.signerSegments(policy, Number.POSITIVE_INFINITY) ?? staticSignerSegments(policy)
    return [this.identity.id, [...segments.at(-1)?.signers ?? []].sort()]
  }

  /** Whether the policy of `domain` reckons with voters or orderers who lie: then each holds content itself. */
  #liesReckoned(domain: string): boolean {
    const order = this.#sequencePolicy(domain)
    return order !== null ? order.kind === 'bft-qc' : reckonsWithLiars(this.#settlement(domain))
  }

  /**
   * Whether the content that an entry of `domain` declares is here whole, or, where nobody is reckoned to lie, in one
   * of the log's places. No other is ordered, nor voted for: also no `bind` whose program is missing.
   */
  #contentHere(domain: string, entry: LogEntry | SealedCopy): boolean {
    const sealed = 'row' in entry ? entry.row : null
    return this.#declaredContent.holds(domain, sealed?.id ?? (entry as LogEntry).id, !this.#liesReckoned(domain), () => {
      const label = domainLabel(this.#specOf(domain))!
      if (label === 'public') return declaredContent(entry as LogEntry, label)
      const row = sealed ?? this.#rowOf(domain, (entry as LogEntry).id)
      return row?.entry === undefined ? [] : contentOf({ label, entry: row.entry })
    })
  }

  /** The application's state by domain. */
  readonly #appStates = new Map<string, HostedState>()

  /**
   * Supply `domain`'s application state to the batches this device certifies, where the domain's
   * policy asks for it (`SequencePolicy.stateBefore`). `compute` is asked for each settled height (0:
   * nothing settled yet) once the final fold stands there, with the format the policy names, and
   * answers the 32-byte root (hex) of the state after that height: the next batch carries it as the
   * state before it. Until it does, this device neither proposes nor votes. The answer
   * - is a function of the final state alone, the same on every member and after a restart or a start
   *   from a checkpoint, never of how a device got there;
   * - is for the height asked about: `queryFinal` names the one it answered at (`cut.sequence`).
   *   Where the chain has moved on answer null; the next height is asked for by itself.
   * - of a private domain is made with the group key `at.stateKey` names.
   *
   * A batch without entries leaves the state as it is: the host is not asked again, and where it has to
   * be (after a restart) another answer than the chain names is an error (`APP_STATE_CHANGED`).
   *
   * After a null for any other reason call `again` once there is an answer. One host a domain.
   */
  attachAppState(name: string, compute: (at: AppStateCut, format: string) => string | null | Promise<string | null>): { readonly again: () => void; readonly detach: () => void } {
    const domain = this.domainOf(name)
    this.#assertOpen()
    if (this.#appStates.has(domain)) throw new Error(`APP_STATE_ATTACHED: ${domain}`)
    const entry = { compute, known: null, first: null, asking: false, again: false, error: null as string | null }
    this.#appStates.set(domain, entry)
    const again = () => { this.#askAppState(domain) }
    again()
    return { again, detach: () => { if (this.#appStates.get(domain) === entry) this.#appStates.delete(domain) } }
  }

  /** The root the next batch must name because the last one settled nothing: the one that batch names. Null after entries, in another format, or where the last batch is not held. */
  #quietRoot(domain: string, format: string | undefined): string | null {
    const last = this.#lanes.runtime.lastBatch(domain)
    return last?.ids.length === 0 && last.stateBefore !== undefined && last.stateBefore.format === format ? last.stateBefore.root : null
  }

  #appStateAt(domain: string, head: string, format: string): string | null {
    const known = this.#appStates.get(domain)?.known
    return known?.head === head && known.format === format ? known.root : null
  }

  /** Why `domain` stands still here when it is only because this device, which certifies it, does not know the application's state; else null. */
  #lacksAppState(domain: string, lane: LaneRecord): SequenceWait | null {
    if (!awaitsBatch(lane.waiting) || lane.policy?.stateBefore === undefined || this.#appStateAt(domain, lane.chain.head, lane.policy.stateBefore) !== null) return null
    if (this.#seatIn(lane.policy) < 0) return null
    const error = this.#appStates.get(domain)?.error ?? null
    return { kind: 'app-state', ...(error !== null ? { error } : {}) }
  }

  readonly #sequenceListeners = new Set<(domain: string, why: 'decided' | 'content') => void>()

  /** Call `listener` whenever a `settled-sequence` domain was decided again: its chain moved, or entries or an authority cut came (a driver's `poke`). `content`: in any domain, what an entry declares is here now, so this device may order it or vote for it. */
  onSequence(listener: (domain: string, why: 'decided' | 'content') => void): () => void {
    this.#assertOpen()
    this.#sequenceListeners.add(listener)
    return () => { this.#sequenceListeners.delete(listener) }
  }

  /** The committee drivers of this device, by domain (`attachCommittee`). */
  readonly #committees = new Map<string, (frame: Uint8Array, from: object) => void>()
  readonly #committeeLinks = new Set<CommitteeLink>()

  /** Carry `domain`'s committee frames over the peer links: `receive` gets the peers', and the answer sends. One driver a domain. */
  attachCommittee(domain: string, receive: (frame: Uint8Array, from: object) => void): { readonly send: (frame: Uint8Array, to?: unknown) => void; readonly detach: () => void } {
    this.#assertOpen()
    if (this.#committees.has(domain)) throw new Error(`COMMITTEE_ATTACHED: ${domain}`)
    this.#committees.set(domain, receive)
    this.#sendSeats()
    return {
      send: (frame, to) => { for (const link of this.#committeeLinks) if (to === undefined || to === link) link.sendCommitteeFrame(domain, frame) },
      detach: () => {
        if (this.#committees.get(domain) !== receive) return
        this.#committees.delete(domain)
        this.#sendSeats()
      },
    }
  }

  /** The links that carry votes by tag, and what the keys for them are made of. */
  readonly tagLinks = new Set<TagLink>()
  /** The same through the service, for those whom no link leads to: an app brings it. */
  tagRelay: TagRelay | null = null
  /** Votes by tag (log-session-tags.ts), once voting has loaded. */
  get tags(): SessionTags | null { return this.#members.on?.tags ?? null }

  /** A peer link that carries committee frames; the returned function detaches it. */
  attachCommitteeLink(link: CommitteeLink): () => void {
    this.#committeeLinks.add(link)
    if (this.#committees.size > 0) link.sendSeats([...this.#committees.keys()])
    return () => { this.#committeeLinks.delete(link) }
  }

  #sendSeats(): void {
    for (const link of this.#committeeLinks) link.sendSeats([...this.#committees.keys()])
  }

  /** A committee frame a link brought; dropped where this device runs no driver of the domain. */
  receiveCommitteeFrame(domain: string, frame: Uint8Array, from: object): void {
    this.#committees.get(domain)?.(frame, from)
  }

  /** This session's place among the members of `policy`; -1 without one. */
  #seatIn(policy: SequencePolicy): number {
    return this.orderingKey === null ? -1 : sequenceMembers(policy).findIndex(m => m.key === this.orderingKey!.publicKeyHex)
  }

  /**
   * Whether this session certifies batches of `domain`, alone or with others: the next one, or those
   * after a change the chain has not passed yet.
   */
  #certifies(domain: string): boolean {
    return [this.#laneRecord(domain)?.policy, this.#sequencePolicy(domain)].some(policy => policy != null && this.#seatIn(policy) >= 0)
  }

  /**
   * Whether this device certifies the batches of a private domain whose key it does not hold. It
   * can neither read the entries' times nor tell an entry from junk, so it orders nothing, and says so
   * (`SequenceWait` `key`) instead of closing windows over entries it cannot see.
   */
  #certifiesBlind(domain: string): boolean {
    const label = domainLabel(this.#domainSpecs.get(domain))
    return label !== undefined && label !== 'public' && this.getGroupKey(label) === null && this.#certifies(domain)
  }

  /** Whether this device is the sequencer of `domain`'s next batch, by the binding in force at its height. */
  #sequences(domain: string): SequencePolicy | null {
    const policy = this.#laneRecord(domain)?.policy
    return policy?.kind === 'sequencer' && this.#seatIn(policy) === 0 ? policy : null
  }

  /** What `orderingKey` signed, where the host keeps a journal (`LogSessionOptions.signing`). */
  readonly signing: ProtocolStepJournal | null

  /** Places (`batchPlace`) this device signed a batch at, before the batch is judged and held like any other. */
  readonly #signedBatches = new Set<string>()

  /** Read the certificates of `domain` the service holds past this device's. */
  async #pullCertificates(domain: string): Promise<void> {
    const host = this.host
    if (host === null || this.#laneSegments(domain) === null) return
    await this.#readyOrders()
    for (let asked: number | null = this.certificateReach(domain).height; asked !== null;) {
      const from: number = asked
      const page: CertificatePage = await this.#withHostClock(() => host.certificatesAfter(this.logId, domain, from, this.#reader(domain)))
      const certificates = [...page.evidence, ...page.certificates].flatMap(c => {
        try { return [unpackCertificate(this.logId, domain, c)] } catch { return [] }
      })
      // First, so that what it brings doesn't count as something the service lacks (`owedCertificate`)
      this.#at.tips.set(domain, page.tip)
      await this.ingestCertificates(certificates)
      if (!page.more) await this.#giveWanted(domain, page.wants)
      // A page may end between two certificates of one height
      const last = page.certificates.at(-1)?.height ?? from
      asked = page.more && last > from ? Math.max(from + 1, last - 1) : this.#lanes.runtime.lacks(domain, page.tip, from)
    }
    this.#at.certificates.add(domain)
    if (this.#start(domain) !== null && this.#evidenceMoved(domain)) this.#notifyChange([domain])
  }

  /** Read the service's certificates of every domain on the lane not read since this session opened (a boot answer carries none). */
  async pullCertificates(): Promise<void> {
    for (const domain of this.#allDomains()) {
      if (this.#at.certificates.has(domain) || this.#laneSegments(domain) === null) continue
      try { await this.#pullCertificates(domain) } catch (err) { if (!isReadRefused(err)) throw err }
    }
  }

  /**
   * The newest batch of `domain` that this device certifies with others and the service
   * lacks as far as it knows, and this device's place among the members; else null.
   */
  owedCertificate(domain: string): { readonly head: string; readonly member: number } | null {
    const served = this.#at.tips.get(domain), lane = this.#laneRecord(domain)
    if (served === undefined || lane?.policy == null || this.#lanes.runtime.owes(domain, served) === null) return null
    const member = this.#seatIn(lane.policy)
    return member < 0 ? null : { head: lane.chain.head, member }
  }

  /** Give the service the certificates it lacks (it stores and relays them; one that lost its store gets them back). */
  async pushCertificates(): Promise<void> {
    const host = this.host
    if (host === null || this.#laneRuntime === null) return
    const { runtime } = this.#lanes
    const put = async (domain: string, certificates: readonly HeldCertificate[]): Promise<{ readonly whole: boolean; readonly lacks: number | null }> => {
      let lacks: number | null = null
      for (let at = 0, page = certificates.slice(0, 0); at < certificates.length; at += page.length) {
        let bytes = 0
        page = certificates.slice(at, at + PUT_CERTIFICATES_BATCH).filter(({ certificate: c }, i) => (bytes += c.proof.length + 32 * c.batch.ids.length) <= PUT_CERTIFICATES_BYTES || i === 0)
        const answer = await this.#withHostClock(() => host.putCertificates(this.logId, domain, page.map(c => packCertificate(c.certificate))))
        if (answer.accepted < page.length) return { whole: false, lacks }
        for (const c of page) this.#served.add(c.digest)
        if (answer.lacks !== null) lacks = Math.min(lacks ?? answer.lacks, answer.lacks)
        await this.#giveWanted(domain, answer.wants)
      }
      return { whole: true, lacks }
    }
    for (const [domain, tip] of this.#at.tips) {
      for (const c of runtime.evidence(domain)) if (!this.#served.has(c.digest)) { await put(domain, [c]); this.#served.add(c.digest) }
      // Down from the end of the chain, twice as deep each time, until the service holds what the lowest of them goes on from
      for (let from = runtime.owes(domain, tip); from !== null;) {
        const chain = runtime.chain(domain, from), end = chain.at(-1), owed = chain.filter(c => !this.#served.has(c.digest))
        if (end === undefined || owed.length === 0) break
        const { whole, lacks } = await put(domain, owed)
        if (!whole) break
        const { height } = end.certificate.batch
        this.#at.tips.set(domain, { height, head: end.digest })
        from = lacks === null || lacks > from ? null : Math.max(0, lacks - 1 - 2 * (height - lacks))
      }
    }
  }

  /** Give the service what a batch or a vote that counts names and it doesn't hold, whoever wrote it. What no other device names isn't given, however it asks. */
  async #giveWanted(domain: string, wants: readonly string[]): Promise<void> {
    for (let asked = wants; asked.length > 0;) {
      if (await this.#giveNamedEntries(domain, asked) === 0 || asked.length < MAX_WANTED || this.#laneSegments(domain) === null) return
      // An answer names so many at most: there may be more
      const { height } = this.#at.tips.get(domain) ?? { height: 0 }
      asked = (await this.#withHostClock(() => this.host!.certificatesAfter(this.logId, domain, height, this.#reader(domain)))).wants
    }
  }

  /** Those of `ids` that are here and named, given to the service; how many it took. */
  async #giveNamedEntries(domain: string, ids: readonly string[]): Promise<number> {
    let taken = 0
    const rows = ids.filter(id => this.#namedBy(domain, id) === 'log').flatMap(id => this.#entries.rows(domain, id).slice(0, 1)).filter(row => row.entry !== undefined)
    let some: GivenEntry[] = [], bytes = 0
    const give = async () => { if (some.length > 0) taken += (await this.#submitEntries(domain, some)).filter(r => r.ok).length; some = []; bytes = 0 }
    for (const row of rows) {
      if (some.length >= SUBMIT_BATCH_ENTRIES || (some.length > 0 && bytes + row.entry!.length > LOG_BATCH_BYTES)) await give()
      some.push({ entry: row.entry!, keys: signerKeys([row.entry!], this.keyOf) })
      bytes += row.entry!.length
    }
    await give()
    return taken
  }

  /** The certificates the service was given since this session opened. */
  readonly #served = new Set<string>()

  /** Certificates dated past this device's clock, taken once due. */
  readonly #futureCertificates: SequenceCertificate[] = []

  /** Keep a certificate judged here, with the bindings it is valid under, so a reopen judges it no more. */
  #keepCertificate(c: SequenceCertificate): void {
    this.#store?.putCertificate({ certificate: c, digest: sequenceBatchDigest(c.logId, c.domain, c.batch), by: this.#lanes.runtime.validUnder(c) })
  }

  /** What this device's own store kept of the lane, judged when it was taken. */
  #restoreLanes(certificates: readonly StoredCertificate[], batches: ReadonlyMap<string, readonly SettledBatch[]>, voided: ReadonlyMap<string, readonly string[]>): Set<string> {
    const changed = new Set<string>()
    for (const [domain, ids] of voided) for (const id of ids) this.#noteVoidEntry(domain, id)
    for (const { certificate, by } of certificates) {
      if (!this.#hasBatches(certificate.domain)) continue
      this.#lanes.runtime.restoreCertificate(certificate, by)
      // Stored unjudged is this device's own, signed just before it stopped
      if (by.length === 0) this.#signedBatches.add(batchPlace(certificate.domain, certificate.batch))
      changed.add(certificate.domain)
    }
    for (const [domain, settled] of batches) if (settled.length > 0 && this.#hasBatches(domain)) this.#lanes.runtime.restore(domain, settled)
    return changed
  }

  /** Fold these again, and what the votes taken since moved. */
  async #refoldVoted(...also: readonly string[]): Promise<void> {
    const moved = [...this.#votesMoved]
    this.#votesMoved.clear()
    if (moved.length > 0) this.#emitEvidence(moved)
    await this.#refold([...also, ...moved])
  }

  /** Fold again the domains whose decisions may have moved (all application domains when the authority's did). */
  async #refold(changed: Iterable<string>): Promise<void> {
    const set = new Set(changed)
    if (set.size === 0) return
    const domains = set.has(AUTHORITY_DOMAIN) ? [...this.#domainSpecs.keys()] : [...set].filter(d => d !== AUTHORITY_DOMAIN)
    if (set.has(AUTHORITY_DOMAIN)) {
      const before = this.#decisions.get(AUTHORITY_DOMAIN)?.finalThroughMs
      this.#decideAuthority()
      if (this.#decisions.get(AUTHORITY_DOMAIN)?.finalThroughMs !== before) this.#notifyChange([AUTHORITY_DOMAIN])
    }
    const rights = set.has(AUTHORITY_DOMAIN)
    if (rights) this.#wakeTouched()
    for (const d of domains) {
      if (!this.#domainSpecs.has(d)) continue
      if (rights) this.#heedRotation(d)
      await this.#entries.takeWaiting(d, rights)
      if (rights && !set.has(d) && this.#resting.get(d) === this.#cameTo(d)) continue
      await this.#rebuildDomainEngine(d)
    }
    // Somebody may have asked for a closing, or answered
    void this.#members.on?.closings.look().catch(() => undefined)
    void this.#members.on?.places.look().catch(() => undefined)
    for (const d of set) this.#members.on?.tags.notifyConfirm(d)
    if (set.has(AUTHORITY_DOMAIN)) for (const d of domains) this.#members.on?.tags.notifyConfirm(d)
  }

  /** Domains where nothing is open, so a change of the rules alone moves nothing there: a log can have ten thousand of them. */
  readonly #resting = new Map<string, string>()
  /** The rules that they rest under. */
  #restUnder: AuthorityRegisters | null = null
  /** What came of `domain` to this device: once more is here, it doesn't rest. */
  #cameTo(domain: string): string { return `${this.#entries.known.get(domain)?.size}/${this.#votes.book(domain).version}` }
  /** `domain` is folded, and rests if nothing there waits for anything: every entry held is final, its signers' word counts in full, and nobody orders it here. */
  #rest(domain: string, rows: number, finalCount: number, decided: DomainDecisions | null): void {
    const through = decided?.finalThroughMs ?? null
    if (rows === finalCount && !this.#interrupted.has(domain) && !this.#byTopic(domain) && this.#laneSegments(domain) === null && !this.#bindingsAfterCheckpoint.has(domain) && this.#lacksHistory(domain) === null &&
      (through === null ? this.#votes.book(domain).version === 0 : through < this.#authorityFinal())) this.#resting.set(domain, this.#cameTo(domain))
  }
  /** Those rest no more that the rules say something else about since: their own settings and programs, or an entry of theirs that was withdrawn or hidden. */
  #wakeTouched(): void {
    const was = this.#restUnder, is = this.#authorityView?.latest().registers ?? null
    if (was === is || is === null) return
    this.#restUnder = is
    if (was === null || was.withdrawn.size !== is.withdrawn.size || was.hidden.size !== is.hidden.size || [...keysChanged(was.domainSources, is.domainSources)].length > 0) { this.#resting.clear(); return }
    for (const field of ['domainFinality', 'domainPrivacy', 'domainUses'] as const) for (const domain of keysChanged(was[field], is[field])) if (was[field].get(domain) !== is[field].get(domain)) this.#resting.delete(domain)
    for (const topic of keysChanged(was.bindings, is.bindings)) for (const bound of [was.bindings.get(topic), is.bindings.get(topic)]) if (bound !== undefined && was.bindings.get(topic) !== is.bindings.get(topic)) this.#resting.delete(bound.domain)
  }

  readonly #evidenceListeners = new Set<(domains: readonly string[], from?: object) => void>()

  /**
   * Call `listener` when this device takes or gives votes that count, or certificates (the peer fabric
   * passes these on), with the link they came by when a link brought them.
   */
  onEvidence(listener: (domains: readonly string[], from?: object) => void): () => void {
    this.#assertOpen()
    this.#evidenceListeners.add(listener)
    return () => this.#evidenceListeners.delete(listener)
  }

  #emitEvidence(domains: readonly string[], from?: object): void {
    for (const l of this.#evidenceListeners) {
      try { l(domains, from) } catch { /* A listener's failure is its own */ }
    }
  }

  /** Whether this device votes (a replaced signer until it closed its segment), or signs batches as a sequencer, for any domain of the log now. */
  get signsFinality(): boolean {
    for (const domain of this.#allDomains()) {
      if (this.#votingPolicy(domain) !== null || this.#sequences(domain) !== null) return true
    }
    return false
  }

  /** Through which time this device has closed `domain` as a voter. */
  #closedHere(domain: string): number {
    if (domain === AUTHORITY_DOMAIN && this.#rulesOrdered()) return this.#laneRecord(domain)?.chain.atMs ?? Number.NEGATIVE_INFINITY
    return this.#votes.held(domain)?.closedThrough(this.#votes.self) ?? Number.NEGATIVE_INFINITY
  }

  /**
   * The policy this device votes on `domain` under, and until when (`until`; +Infinity while it is
   * a signer now). One that was rotated away, removed or demoted closes the time it signed for: its
   * votes up to then count, and where the others are too few nothing after its last closing would be
   * final without it. Null once it has closed that.
   */
  #votingPolicy(domain: string): Voting | null {
    const bindings = this.#finalityBindings(domain), closed = this.#closedHere(domain)
    for (let i = bindings.length - 1; i >= 0; i--) {
      const policy = settlementOf(bindings[i]!.verifier)
      // A time that a step ended is decided by the votes it names
      if (policy === null || bindings[i + 1]?.goesOn !== undefined) continue
      const until = Math.min(this.#signsUntil(domain, policy), i + 1 < bindings.length ? bindings[i + 1]!.from - 1 : Number.POSITIVE_INFINITY)
      if (until >= bindings[i]!.from && closed < until) return { policy, until }
    }
    return null
  }

  /** Those who vote while they are there (member-presence.ts); null where nobody does, or until the code for it is here. */
  #presence(): SessionPresence | null { return this.#settlement(AUTHORITY_DOMAIN)?.oneLiarIn == null ? null : this.#members.for(AUTHORITY_DOMAIN)?.presence ?? null }
  /** Who said to this device at the last call that they are there (`SessionPresence.take`): a link brought it. Null where nobody asks, or until the code for it is here. */
  get hereLinks(): Pick<SessionPresence, 'take' | 'tell'> | null { return this.#presence() }

  /** Whether `id` votes on `domain` now, or this device still owes it votes: it is given the domain's entries for that, also where it can't open them. */
  votesOnDomain(name: string, id: PrincipalId = this.identity.id): boolean {
    const domain = this.domainOf(name)
    if (id === this.identity.id) return this.#votingPolicy(domain) !== null
    const binding = this.#finalityBindings(domain).at(-1), policy = binding === undefined ? null : settlementOf(binding.verifier)
    return policy !== null && this.#signsUntil(domain, policy, id) === Number.POSITIVE_INFINITY
  }

  /** The last time that `me` is a signer of `policy` in `domain` for: +Infinity for a key it lists or a role it holds, -Infinity where it never was one. */
  #signsUntil(domain: string, policy: ResolvedSettlement, me: PrincipalId = this.identity.id): number {
    const view = this.#authorityView
    if ((policy.oneLiarIn === null || view === null) && policy.keys.includes(me)) return Number.POSITIVE_INFINITY
    if ((policy.roles.length === 0 && policy.oneLiarIn === null) || view === null) return Number.NEGATIVE_INFINITY
    // From where the authority starts here: what lies before its checkpoint is final
    const segments = view.signerSegments(policy, view.startsAtMs === Number.NEGATIVE_INFINITY ? view.startsAtMs : view.startsAtMs + 1, endsIn(this.#finalityBindings(domain)))
    const last = segments.findLastIndex(s => s.signers.includes(me))
    return last < 0 ? Number.NEGATIVE_INFINITY : last + 1 < segments.length ? segments[last + 1]!.from - 1 : Number.POSITIVE_INFINITY
  }

  /**
   * What a voter may still list of `domain` in a vote dated `atMs`: copies of held entries, with their times. One that hides its date (`at`) has any
   * from the start to `last`, and counts as dated a moment after this device first knew of it (`t`): so far the clocks of two devices differ anyway.
   */
  * #votable(domain: string, atMs = this.#now()): Generator<Votable> {
    if (domain === AUTHORITY_DOMAIN) {
      if (this.#rulesOrdered()) { for (const { entry, t } of this.#authorityView?.unplaced() ?? []) yield { copy: entry.id, t, last: t, at: t, entry }; return }
      for (const [id, entry] of this.#authorityView?.entries() ?? []) { const t = entry.head.at!; yield { copy: id, t, last: t, at: t, entry } }
      return
    }
    const base = this.#checkpointBases.get(domain), heldBack = this.#heldBackWrites(domain), openly = this.#votesOpenly(domain)
    for (const [id, entry] of this.#entries.known.get(domain) ?? []) {
      const t = entry.head.at!
      // A vote naming a write kept back would hand it out
      if ((base && t <= base.throughMs) || heldBack.has(id)) continue
      for (const copy of this.#copiesOf(domain, [id])) yield { copy, t, last: t, at: openly && this.#entries.row(domain, copy)!.at === 0 ? null : t, entry }
    }
    yield* this.#sealedVotable(domain, atMs)
  }

  /** Those of them that this device can't open. */
  * #sealedVotable(domain: string, atMs = this.#now()): Generator<Votable> {
    const base = this.#checkpointBases.get(domain), book = this.#votes.held(domain), skew = this.#maxFutureSkew(domain)
    for (const sealed of this.#entries.sealed(domain)) {
      const { at, row: { copy } } = sealed
      if (base && at !== null && at <= base.throughMs) continue
      const known = this.#knownSince.get(domain)?.get(copy)
      const t = at ?? (known === undefined ? book?.datesListed(this.#votes.self, copy)?.first ?? atMs : known + CLOCK_NOISE_MS)
      yield { copy, t, last: at ?? t + skew, at, entry: sealed }
    }
  }

  /** Whether `domain` is private and this device has no key of its group. */
  #blindOn(domain: string): boolean { const label = domainLabel(this.#specOf(domain)); return label !== undefined && label !== 'public' && this.getGroupKey(label) === null }

  /** Whether this device's votes on `domain` can be read by everybody: it has no key that the group still writes under. They say no more then than anybody sees. */
  #votesOpenly(domain: string): boolean {
    const label = domainLabel(this.#specOf(domain))!
    return this.#blindOn(domain) || (label !== 'public' && !this.#sealsAt(label, this.getGroupKey(label)!.epoch, Number.MAX_SAFE_INTEGER))
  }

  /** The dates at which `domain` has to be closed for the sake of its deadlines, once it is closed through `closed`. A device that can't read it learns of them by being asked. */
  #deadlineDates(domain: string, closed: number): readonly OpenDate[] {
    const open = (this.#engines.get(domain)?.ahead.deadlines ?? []).filter(t => t > closed)
    return open.length === 0 ? open as [] : deadlineDates(open.slice(0, DEADLINES_KEPT), open.length > DEADLINES_KEPT ? open.at(-1) : undefined, closed, this.#now())
  }

  /**
   * Whether `entry` is dated before a deadline it goes by, and came here only after that had passed: nobody can tell whether it was written then. This device
   * shuts it out, unless another voter had it in time.
   */
  #afterDeadline(domain: string, copy: string, entry: LogEntry): boolean {
    const engine = this.#engines.get(domain)?.ahead, known = this.#knownSince.get(domain)?.get(copy)
    if (known === undefined || engine === undefined || engine.deadlines.length === 0) return false
    const first = commandTopics(entry).reduce((t, _, i) => Math.min(t, engine.getOutcome(entry.id, i)?.deadlines?.first ?? Number.POSITIVE_INFINITY), Number.POSITIVE_INFINITY)
    if (first === Number.POSITIVE_INFINITY) return false
    const inTime = first + this.#settlement(domain)!.quietMs
    return known > inTime && this.#votes.held(domain)?.othersListed(copy, this.#votes.self, inTime) !== true
  }

  /**
   * Whether this device's next vote lists this copy for the first time. One whose content isn't here isn't listed: it is closed over all the same,
   * so it doesn't hold up the others.
   */
  #unlisted(domain: string, { copy, at, entry }: Votable): boolean {
    if (domain === AUTHORITY_DOMAIN && this.#rulesOrdered()) return true
    const book = this.#votes.held(domain), self = this.#votes.self
    // Listed without its date, it is listed again where that turns out later than the vote
    if (at === null ? book?.listedBy(self, copy) === true : book?.vote(self, copy, at) === 'accept') return false
    if (domain === AUTHORITY_DOMAIN && !('row' in entry) && entry.says.some(said => assertionOf(said)?.relation === 'present') && this.#presence()?.rightly(entry)?.rightly !== true) return false
    if (!('row' in entry) && domain !== AUTHORITY_DOMAIN && this.#afterDeadline(domain, copy, entry)) return false
    return (!('row' in entry) || this.#mayStand(domain, entry)) && this.#contentHere(domain, entry)
  }

  /**
   * Whether a sealed entry that this device can't open has a place in the log, as the log's service checks one: its author may write at its date,
   * under a key that the group still wrote under then. Its signature and that it isn't dated ahead were checked before it was held.
   */
  #mayStand(domain: string, { row, by, at, epoch }: SealedCopy): boolean {
    const view = this.#authorityView, label = domainLabel(this.#specOf(domain))!, group = view?.latest().registers.groups.get(label)
    if (view === null || group?.epochs.has(epoch) !== true || view.withdrawn(domain, row.id)) return false
    const t = at ?? this.#now()
    if (t < this.#genesis.createdAtMs || t < view.startsAtMs || this.#sealedTooOld(domain, row.copy, epoch, t)) return false
    if (at !== null) return view.can(by, 'write', this.logId, t)
    const key = this.keyOf(by)
    return key !== null && group.pseudonyms.get(epoch)?.has(pseudonymHash(key)) === true
  }

  /** By domain, when this device came to know of each entry (its copy's id, an authority entry's own): voters wait a little for what else is on its way. One that isn't here it has known for long. */
  readonly #knownSince = new Map<string, Map<string, number>>()
  #noteKnown(domain: string, id: string): void {
    let known = this.#knownSince.get(domain)
    if (known === undefined) this.#knownSince.set(domain, known = new Map<string, number>())
    if (known.has(id)) return
    if (known.size >= MAX_KNOWN_SINCE) for (const old of [...known.keys()].slice(0, MAX_KNOWN_SINCE / 2)) known.delete(old)
    known.set(id, this.#now())
    this.#askBudget.came(domain)
  }

  /** The times that somebody waits for to be closed (`askClosing`), by domain, and when this device heard it. */
  readonly #asks = new Map<string, { readonly throughMs: number; readonly heardMs: number; readonly own: boolean }[]>()
  /** Those that a vote may still answer. Later each is asked anew by whoever still waits. */
  #asksOf(domain: string) {
    const lastsMs = 2 * this.#patience(domain)
    return (this.#asks.get(domain) ?? []).filter(a => a.heardMs + lastsMs >= this.#now())
  }
  readonly #askBudget = new AskBudget()
  /** By domain, how long somebody has waited there without a pause. */
  readonly #rushes = new Map<string, Rush>()

  /**
   * What this device hasn't closed of `domain` as its voter. The authority is closed past the entries of every domain, since no domain is final
   * further than it is. `until`: a voter that is none any more closes the time it was one for.
   */
  #openDates({ domain, policy, until }: { readonly domain: string; readonly policy: VotePace; readonly until: number }): OpenDate[] {
    const { intervalMs } = policy, pause = (d: string) => ({ pauseMs: askedPause(policy, this.#rushes.get(d)) })
    const asks = (d: string) => this.#asks.get(d) ?? [], asked = (d: string, t: number) => asks(d).some(a => a.throughMs === t)
    const closed = this.#closedHere(domain), open: OpenDate[] = [], since = (d: string, id: string): number => this.#knownSince.get(d)?.get(id) ?? Number.NEGATIVE_INFINITY
    for (const one of this.#votable(domain)) {
      const { copy, t, last, entry } = one
      if (last <= closed) continue
      const known = since(domain, copy), whole = this.#contentHere(domain, entry)
      if (t > closed) open.push({ t, knownMs: Math.max(known, t), unlisted: this.#unlisted(domain, one), asked: asked(domain, t), ...pause(domain), ...(whole ? {} : { holdsMs: Math.max(known, t) + intervalMs }) })
      if (last > t) open.push({ t: last, knownMs: Math.max(known, last), unlisted: this.#unlisted(domain, one) })
    }
    // Also where nothing is dated there: whoever asks may wait to hear that an entry of theirs can't count any more
    for (const { throughMs: t, heardMs } of asks(domain)) if (t > closed) open.push({ t, knownMs: Math.max(heardMs, t), unlisted: false, asked: true, ...pause(domain) })
    if (domain !== AUTHORITY_DOMAIN) open.push(...this.#deadlineDates(domain, closed))
    // Whoever had a right until then could still date something before that
    if (this.#authorityView !== null) for (const end of openEnds(authorityGenesisOf(this.#genesis), this.#authorityView.latest().registers, domain, closed)) open.push({ ...end, unlisted: false })
    // The next voters wait for these
    if (domain === AUTHORITY_DOMAIN) open.push(...(this.#presence()?.openDates() ?? []).filter(({ t }) => t > closed))
    if (domain === AUTHORITY_DOMAIN) for (const d of this.#domainSpecs.keys()) {
      const order = this.#sequencePolicy(d)
      if (order === null && this.#settlement(d) === null) continue
      // Batches go by the authority as far as it is final, and by none from longer ago than `rulesMs`. So it need not be closed for each of them:
      // from half of that on it is, before one has to wait for it. After a longer pause whoever orders asks for it
      const from = Math.max(order === null ? closed : closed + (this.#finalityBindings(d).at(-1)?.rulesMs ?? order.windowMs) / 2, this.#checkpointBases.get(d)?.throughMs ?? Number.NEGATIVE_INFINITY)
      // Those of a calendar everybody has known for long
      const byTopic = this.#byTopic(d)
      for (const { copy, t } of this.#heldTimes(d)) if (t > from) open.push({ t, ...byTopic ? { byTag: true } : {}, knownMs: byTopic ? t : Math.max(since(d, copy), t), unlisted: false, asked: byTopic || asked(d, t), ...pause(d) })
      for (const { throughMs: t, heardMs } of asks(d)) if (t > from) open.push({ t, knownMs: Math.max(heardMs, t), unlisted: false, asked: true, ...pause(d) })
      if (!byTopic && order === null) open.push(...this.#deadlineDates(d, from))
    }
    // Whoever lost the right to write could still date something before that
    else for (const { id, t } of this.#pageTurns()) if (t > closed) open.push({ t, knownMs: Math.max(since(AUTHORITY_DOMAIN, id), t), unlisted: false, asked: asked(AUTHORITY_DOMAIN, t), ...pause(AUTHORITY_DOMAIN) })
    // None closes past this device's own write, dated and still being written: the vote after it lists it
    for (const { at, untilMs } of this.#writingNow(domain)) open.push({ t: at, knownMs: at, unlisted: false, holdsMs: untilMs })
    if (Number.isFinite(until)) open.push({ t: until, knownMs: until + 1, unlisted: false })
    return open
  }

  #turns: { readonly of: number; readonly dates: readonly PageTurn[] } = { of: 0, dates: [] }
  /** The authority's entries that every domain is closed past (`turnsPage`). */
  #pageTurns(): readonly PageTurn[] {
    const entries = this.#authorityView?.entries()
    if (entries === undefined || (entries.size === this.#turns.of && !this.#rulesOrdered())) return this.#turns.dates
    const { registers } = this.#authorityView!.latest()
    const voting = new Set(this.#allDomains().flatMap(d => this.#finalityBindings(d).flatMap(b => settlementOf(b.verifier)?.roles ?? [])))
    this.#turns = { of: entries.size, dates: [...entries.values()].filter(e => turnsPage(e, voting, registers)).map(e => ({ id: e.id, t: this.#authorityView!.positionOf(e), votesOnly: !turnsPage(e, NOBODY_VOTES, registers) })) }
    return this.#turns.dates
  }

  /**
   * What this device says about `domain` in a vote dated `atMs`: the copies it holds and has not listed, and that it has now listed
   * all it ever will that is dated up to `through`. Null where it has nothing to say. More than one vote holds goes on in the
   * next, and only the last one closes.
   */
  #say(domain: string, through: number, atMs: number): Partial<Vote> | null {
    const book = this.#votes.book(domain), closed = this.#closedHere(domain)
    const list: { readonly copy: string; readonly t: number; readonly at: number | null }[] = []
    // A listing says nothing about a date later than its vote: before a hidden one is closed over, it is listed again
    const again: { readonly copy: string; readonly t: number; readonly at: null }[] = []
    for (const one of this.#votable(domain, atMs)) {
      const { copy, t, last, at } = one
      // What it has closed it can't list any more. Until then it accepts, also as a signer who was away
      // One dated ahead of its clock waits: a vote counts for nothing dated later than itself
      if (last <= closed || t > atMs) continue
      if (this.#unlisted(domain, one)) list.push({ copy, t, at })
      else if (at === null && (book.datesListed(this.#votes.self, copy)?.last ?? Number.POSITIVE_INFINITY) < Math.min(last, through)) again.push({ copy, t, at })
    }
    // The oldest go first, since a later vote would be too late for them
    list.sort((a, b) => a.t - b.t || (a.copy < b.copy ? -1 : 1))
    const closing = through >= 0 && through > closed
    if (closing) list.push(...again)
    if (list.length === 0 && !closing) return null
    const closes = closing && list.length <= LISTED_AT_ONCE
    return {
      list: list.slice(0, LISTED_AT_ONCE).map(({ copy, at }) => ({ copy: hexToBytes(copy), at })),
      closed: closes ? through : null,
    }
  }

  /** The domains this device votes on, the authority first: no other is final further than it is. Topics settled singly have votes of their own (`SessionPlaces`). */
  #duties(): readonly VotingDuty[] {
    return this.#allDomains().flatMap(domain => { const voting = this.#byTopic(domain) ? null : this.#votingPolicy(domain); return voting === null ? [] : [{ domain, ...voting }] })
  }

  /** When whoever orders the rules closes them next because somebody waits for that, or null. */
  #rulesDueAt(): number | null {
    const policy = this.#laneRecord(AUTHORITY_DOMAIN)?.policy
    return policy == null ? null : voteDueAt(policy, this.#openDates({ domain: AUTHORITY_DOMAIN, policy, until: Number.POSITIVE_INFINITY }), this.#closedHere(AUTHORITY_DOMAIN), this.#now())
  }

  /** When this device next votes on `domain` (`voteDueAt`), or null. */
  #voteDueOn(duty: VotingDuty): number | null {
    return voteDueAt(duty.policy, this.#openDates(duty), this.#votes.held(duty.domain)?.tip(this.#votes.self)?.atMs ?? null, this.#now())
  }

  /**
   * Give the votes this device owes as a signer of each domain's policy, when due (`voteDueAt`): they list the copies it holds and has
   * not listed, and close the time it has known the entries of. Returns them, by domain (they are
   * stored and on their way; a sync sends them again until the service has them).
   */
  async publishVotes(): Promise<readonly (OwnVote & { readonly domain: string })[]> {
    this.#assertOpen()
    if (this.#futureCertificates.length > 0) await this.ingestCertificates(this.#futureCertificates.splice(0))
    await this.#lookAgain()
    const given: (OwnVote & { readonly domain: string })[] = []
    if (this.#votesRead && this.#votes.votes) this.#members.on?.tags.look()
    try {
      const duties = this.#votesRead ? this.#duties() : [], due: VotingDuty[] = []
      for (const duty of duties) {
        // Declared content that lies here already counts at once
        this.#openDates(duty)
        await this.#declaredContent.looked()
        const at = this.#voteDueOn(duty)
        if (at !== null && at <= this.#now()) due.push(duty)
      }
      // One signature for all of them: the vote on the authority names the others (`Vote.signs`)
      const others = due.filter(({ domain }) => domain !== AUTHORITY_DOMAIN), together = due.length > 1 && duties[0]?.domain === AUTHORITY_DOMAIN
      const say = (duty: VotingDuty) => (atMs: number) => this.#say(duty.domain, closesThrough(duty.policy, this.#openDates(duty), atMs), atMs)
      const all = async (domain: string, say: (atMs: number) => Partial<Vote> | null, bare: Bare = () => false) => {
        for (let last = Number.NEGATIVE_INFINITY; this.#now() > last;) {
          const vote = await this.#votes.vote(domain, say, bare)
          if (vote === null) break
          given.push({ ...vote, domain })
          last = vote.atMs
        }
      }
      for (const duty of others) await all(duty.domain, say(duty), () => together)
      if (together) {
        const { copies, signed } = await this.#votes.unsigned(others.map(({ domain }) => domain)), first = due[0]!.domain === AUTHORITY_DOMAIN ? say(due[0]!) : () => null
        if (copies.length > 0) {
          const vote = await this.#votes.vote(AUTHORITY_DOMAIN, atMs => ({ ...first(atMs), signs: copies }))
          if (vote !== null) { given.push({ ...vote, domain: AUTHORITY_DOMAIN }); signed() }
        }
      }
      if (due[0]?.domain === AUTHORITY_DOMAIN) { const duty = due[0]; await all(AUTHORITY_DOMAIN, say(duty), said => this.#authorityByTag(duty, said)) }
      // Where that came to nothing, now or before this device stopped, each has its own
      for (const { domain } of duties) if (domain !== AUTHORITY_DOMAIN && this.#votes.isBare(domain)) await this.#votes.show(domain)
    } finally {
      // Those of all domains in one request
      if (given.length > 0) this.#votesGoOut()
      await this.#refoldVoted()
    }
    await this.#members.on?.closings.look()
    await this.#members.on?.places.look()
    // Not waited for: with a service it is on its way there and back
    void this.#whileOpen(async () => { await this.#presence()?.look() }).catch(() => undefined)
    return given
  }

  /**
   * Those who vote on the authority, for votes by tag; null where they sign each. They do where no domain settles its topics by itself: then the authority is closed only
   * when something is written.
   */
  #authorityTagGroups(): TagGroups | null {
    const view = this.#authorityView, policy = this.#settlement(AUTHORITY_DOMAIN)
    if (view === null || policy === null || ![...this.#domainSpecs.keys()].some(d => this.#byTopic(d))) return null
    const now = this.#now(), hour = Math.floor(now / VOTING_PERIODS.periodMs), known = this.#authorityTags, at = view.latest().registers
    if (known?.at === at && known.policy === policy && known.hour === hour) return known.groups
    const segments = view.signerSegments(policy, Math.max(now, view.startsAtMs + 1)), first = segments.findLastIndex(s => s.from <= now)
    const all = segments.slice(Math.max(first, 0)).map(voters => { const { accept, refuse } = voteWeights(policy, voters); return { voters, enough: Math.max(accept, refuse) } })
    const own = all.filter(({ voters }) => voters.signers.includes(this.identity.id)), groups = { open: own.filter(({ voters }) => voters.from <= now), all: own }
    this.#authorityTags = { at, policy, hour, groups, voters: new Set(all.flatMap(({ voters }) => voters.signers)) }
    return groups
  }
  #authorityTags: { readonly at: AuthorityRegisters; readonly policy: ResolvedSettlement; readonly hour: number; readonly groups: TagGroups; readonly voters: ReadonlySet<PrincipalId> } | null = null

  /** Everybody whose votes may go by tag. */
  #tagVoters(): ReadonlySet<PrincipalId> {
    const places = this.#members.on?.places.voters() ?? new Set<PrincipalId>(), authority = this.#authorityTagGroups() === null ? null : this.#authorityTags!.voters, known = this.#allTagVoters
    if (authority === null) return places
    if (known?.places === places && known.authority === authority) return known.all
    const all = new Set([...places, ...authority])
    this.#allTagVoters = { places, authority, all }
    return all
  }
  #allTagVoters: { readonly places: ReadonlySet<PrincipalId>; readonly authority: ReadonlySet<PrincipalId>; readonly all: ReadonlySet<PrincipalId> } | null = null

  /** Whether a vote on the authority may go without its signature: one that only moves its time on for closings of topics, within a period. Whatever is written there, and who is there, everybody has to hear. */
  #authorityByTag(duty: VotingDuty, { list = [], closed = null }: Partial<Vote>): boolean {
    const closedMs = this.#closedHere(AUTHORITY_DOMAIN)
    return list.length === 0 && closed !== null && !endsPeriod(VOTING_PERIODS, closedMs, closed) &&
      this.#openDates(duty).every(({ t, byTag }) => byTag === true || t > closed || t <= closedMs) && this.#members.on?.tags.byTag(AUTHORITY_DOMAIN) === true
  }

  /** Have a signature stand for all that this device said by tag so far, before it leaves: nobody else could show it to others. */
  async showVotes(): Promise<void> {
    if (!this.#votesRead) return
    for (const domain of this.#allDomains()) if (this.#votes.isBare(domain)) { await this.#votes.show(domain); this.#votesGoOut() }
  }

  /** The dates of what is held of `domain`, to close past, each with its copy. One that is hidden here has two: when it was listed, and the latest it can be. */
  * #heldTimes(domain: string): Generator<{ readonly copy: string; readonly t: number }> {
    if (this.#byTopic(domain)) {
      const policy = this.#settlement(domain)!, genesisMs = this.#genesis.createdAtMs
      for (const { copy, head } of this.#entries.known.get(domain)?.values() ?? []) for (const t of settlingTimes(policy, genesisMs, head.at!)) yield { copy, t }
      return
    }
    for (const f of this.#entries.known.get(domain)?.values() ?? []) yield { copy: f.copy, t: f.head.at! }
    for (const { copy, t, last } of this.#sealedVotable(domain)) { yield { copy, t }; if (last > t) yield { copy, t: last } }
  }

  /** Resolves when this device has said what it has to say by now where voters agree with each other. `publishVotes` doesn't wait for that. */
  async agreeing(): Promise<void> {
    const { on } = this.#members
    await on?.closings.settled()
    await on?.places.settled()
  }

  /**
   * When `publishVotes` next owes a vote (device clock), or null while it owes none. Nothing else wakes a quiet signer once the
   * writes stop, so a session schedules a sync then.
   */
  nextVoteDueAt(): number | null {
    let next = Number.POSITIVE_INFINITY
    if (this.#votes.error === null) {
      for (const duty of this.#duties()) next = Math.min(next, this.#voteDueOn(duty) ?? Number.POSITIVE_INFINITY)
      next = Math.max(Math.min(next, this.#members.on?.closings.dueAt() ?? Number.POSITIVE_INFINITY, this.#members.on?.places.dueAt() ?? Number.POSITIVE_INFINITY), this.#votes.leftUntil)
    }
    next = Math.min(next, this.#nextBatchDueAt() ?? Number.POSITIVE_INFINITY, this.#presence()?.dueAt() ?? Number.POSITIVE_INFINITY)
    return Number.isFinite(next) ? next : null
  }

  #confirmGroup(domain: string, factId: string) {
    const entry = this.#held(domain)?.get(factId)
    if (entry === undefined) return null
    const at = entry.head.at!
    if (domain !== AUTHORITY_DOMAIN) return this.#byTopic(domain) ? this.#members.on?.places.groupFor(domain, commandTopics(entry)[0]!, at) ?? null : null
    const policy = this.#settlement(AUTHORITY_DOMAIN), seg = policy === null ? undefined : this.#authorityView?.signerSegments(policy, at).findLast(s => s.from <= at)
    return policy === null || seg === undefined ? null : { voters: seg, liars: mayLie(policy, seg) }
  }

  /** Ask `L + 1` members of the group deciding `factId` to confirm its standing by tag instead of triggering signed votes. */
  askConfirm(name: string, factId: string): boolean {
    const domain = this.domainOf(name)
    return this.factStatus(domain, factId) === 'final' || this.#members.for(domain)?.tags.askConfirm(domain, factId) === true
  }

  /**
   * Somebody here waits for the entry `factId` to be final: those who vote are asked to close its date soon, however busy the domain is (`onAsk`). That only
   * makes it faster. An ask that is lost, or one too many, leaves the entry to their next vote, and is said again (`#askThrough`).
   */
  askClosing(name: string, factId: string): void {
    const domain = this.domainOf(name)
    const known = this.#held(domain)?.get(factId)
    if (known === undefined || this.factStatus(domain, factId) === 'final') return
    // A service that closed its date before it has it would shut it out
    const waits = this.host !== null && this.#pendingOutbox.some(item => item.factId === factId)
    if (waits) this.#asksWaiting.set(known.copy, factId)
    this.#askThrough(domain, factId, known.head.at!, !waits)
  }

  /** Entries this device waits for that the service doesn't have yet, by copy: it asks as soon as they are there. */
  readonly #asksWaiting = new Map<string, string>()

  /** By domain, the latest time this device asked for that nobody has closed yet, and when it asks for it again. `sent`: the service has it. */
  readonly #unanswered = new Map<string, { readonly throughMs: number; readonly waitMs: number; readonly againMs: number; sent: boolean }>()

  /**
   * Ask all who vote on `domain` to close `at` soon, the date of the entry `factId` or a deadline, whether they have anything of that date or not. As long as nobody
   * does this device asks again by itself, each time after twice as long: they may never have heard of it.
   */
  #askThrough(domain: string, factId: string | null, at: number, service = true): void {
    const now = this.#now()
    let ask = this.#unanswered.get(domain)
    const before = ask !== undefined && (ask.throughMs === at || (ask.throughMs > at && ask.throughMs <= now)) ? ask : undefined
    if (before === undefined || now >= before.againMs) {
      // Of one that hides its date the others hear only that it lies before now
      const hidden = factId !== null && domain !== AUTHORITY_DOMAIN && this.#copiesOf(domain, [factId]).some(copy => this.#entries.row(domain, copy)?.at === 0)
      const throughMs = before?.throughMs ?? (hidden ? Math.max(at, now) : at)
      if (!this.heardAsk(domain, throughMs, this.identity.id)) return
      const waitMs = before === undefined ? 2 * this.#patience(domain) + 1 : Math.min(2 * before.waitMs, ASK_AGAIN_MAX_MS)
      this.#unanswered.set(domain, ask = { throughMs, waitMs, againMs: now + waitMs, sent: false })
      this.#wakeForAsks(ask.againMs)
    }
    if (ask === undefined || ask.sent || !service || this.host === null || !this.#online) return
    const asked = ask
    asked.sent = true
    // One the service didn't hear is said again when this device next looks
    void this.#askHost(domain, [asked.throughMs]).catch(() => { asked.sent = false })
  }

  /** Tell the service which times are to be closed: those that have come soon, the others once they have. */
  async #askHost(domain: string, times: readonly number[]): Promise<void> {
    if (domain === AUTHORITY_DOMAIN) await this.ownWritesSettled()
    if (this.#closing !== null) return
    await this.#withHostClock(() => this.host!.askClosing(this.logId, this.#request('ask_closing', this.logId, { domain, times })))
  }

  /** This device's writes whose deadlines the service was told, or that set none. */
  readonly #deadlinesTold = new WeakSet<LogEntry>()
  /** Whether a service votes on `domain`, or on the authority, which no domain is final past. */
  #serviceVotes(domain: string): boolean {
    const devices = this.#authorityView?.latest().registers.devices
    return this.host !== null && devices !== undefined && [domain, AUTHORITY_DOMAIN].some(d => this.#settlement(d)?.keys.some(key => !devices.has(key)) === true)
  }

  /**
   * Tell the service the deadlines that this device's own writes set (`Deadlines`): it can't read them itself where a domain is private, and has to close the domain past
   * each when perhaps nobody is there any more. They go with the write. Those that didn't arrive go again with the next sync, until the write is final.
   */
  #tellDeadlines(domain: string): void {
    const engine = this.#engines.get(domain)?.ahead, own = this.#ownUndecided.get(domain)
    if (engine === undefined || own === undefined || !this.#online || this.#byTopic(domain) || !this.#serviceVotes(domain)) return
    const entries: LogEntry[] = [], times = new Set<number>()
    for (const id of own) {
      const entry = this.#entries.known.get(domain)?.get(id)
      if (entry === undefined || this.#deadlinesTold.has(entry) || engine.getOutcome(id, 0)?.status !== 'accepted') continue
      this.#deadlinesTold.add(entry)
      const set = commandTopics(entry).flatMap((_, i) => engine.getOutcome(id, i)?.deadlines?.set ?? []).filter(t => t > this.#now())
      if (set.length > 0) entries.push(entry)
      for (const t of set) times.add(t)
    }
    const all = [...times].sort((a, b) => a - b)
    for (let i = 0; i < all.length; i += DEADLINES_EACH) void this.#askHost(domain, all.slice(i, i + DEADLINES_EACH)).catch(() => { for (const entry of entries) this.#deadlinesTold.delete(entry) })
  }

  /** By domain, the last deadline this device asked for once it had passed. */
  readonly #deadlinesAsked = new Map<string, number>()
  /**
   * Ask again for what nobody has closed yet. Where a deadline has passed and nobody closed the domain past it in the seconds after, this device asks for it too: the voters
   * may not have heard of it, or can't read the domain. Then it looks again after the next one.
   */
  #lookAtAsks(): void {
    const now = this.#now(), final = (domain: string) => this.#decisions.get(domain)?.finalThroughMs ?? Number.NEGATIVE_INFINITY
    for (const [domain, { throughMs, againMs }] of this.#unanswered) {
      if (throughMs <= final(domain) || this.#byTopic(domain)) this.#unanswered.delete(domain)
      else if (againMs <= now) this.#askThrough(domain, null, throughMs)
      else this.#wakeForAsks(againMs)
    }
    for (const domain of this.#domainSpecs.keys()) {
      const times = this.#engines.get(domain)?.ahead.deadlines ?? []
      if (times.length === 0 || this.#settlement(domain) === null || this.#byTopic(domain)) continue
      const passed = times.findLast(t => t + DEADLINE_PATIENCE_MS <= now), coming = times.find(t => t + DEADLINE_PATIENCE_MS > now)
      // Not all who have the page open at the same moment
      if (coming !== undefined) this.#wakeForAsks(coming + DEADLINE_PATIENCE_MS, DEADLINE_PATIENCE_MS * Math.random())
      if (passed === undefined || passed <= Math.max(this.#deadlinesAsked.get(domain) ?? Number.NEGATIVE_INFINITY, final(domain))) continue
      this.#deadlinesAsked.set(domain, passed)
      this.#askThrough(domain, null, passed)
    }
  }
  /** Look at `at`, or a moment later. */
  #wakeForAsks(at: number, laterMs = 0): void {
    const name = `ask ${at}`
    if (!this.#due.has(name)) this.#due.in(name, at + laterMs - this.#now(), () => { this.#lookAtAsks() })
  }

  /** `askClosing` for the newest entry of `topic` that isn't final yet: who acts on a program's final state waits for that one. */
  askTopicClosing(topic: string): void {
    const domain = this.domainOf(topic)
    const rows = this.#heldRows(domain).rows
    for (let i = rows.length; i-- > 0;) {
      const row = rows[i]!, at = this.factStatus(domain, row.id)
      if (at === 'final') return
      if (at !== 'refused' && commandTopics(row.entry).includes(topic)) { this.askClosing(domain, row.id); return }
    }
  }

  readonly #askListeners = new Set<(domain: string, throughMs: number, own: boolean) => void>()
  /** Hears which times somebody waits for to be closed. `own`: this device, which then asks the others who vote, over links and at the service. */
  onAsk(listener: (domain: string, throughMs: number, own: boolean) => void): () => void {
    this.#askListeners.add(listener)
    return () => { this.#askListeners.delete(listener) }
  }

  /**
   * `by` waits until `throughMs` is closed, or somebody the service has checked (null). Counts only for who may write in the domain, so often
   * (`AskBudget`), and for no later time than an entry could have now. The authority also for who only reads: whoever orders a domain waits for it.
   * Whoever asks hears nothing back. Returns whether it counts.
   */
  heardAsk(domain: string, throughMs: number, by: PrincipalId | null): boolean {
    if (this.#closing !== null || (domain !== AUTHORITY_DOMAIN && !this.#domainSpecs.has(domain))) return false
    const policy = this.#settlement(domain), now = this.#now(), own = by === this.identity.id
    if (policy === null || throughMs > now + policy.maxFutureSkewMs) return false
    const asks = this.#asksOf(domain)
    this.#asks.set(domain, asks)
    if (asks.some(a => (a.own || !own) && (a.throughMs === throughMs || (a.throughMs > throughMs && a.throughMs <= now)))) return false
    if (by !== null) {
      const registers = this.#authorityView?.latest().registers
      if (registers === undefined || !(this.#authorityView!.can(by, domain === AUTHORITY_DOMAIN ? 'read' : 'write', this.logId, now) || (domainLabel(this.#domainSpecs.get(domain)) === 'public' && opensWrites(registers)))) return false
      // The others count what this device asks, and it votes on its own as often as it likes
      if (!own && !this.#askBudget.take(domain, registers.accountOf(by) ?? by, policy.intervalMs, now)) return false
    }
    if (asks.length >= MAX_ASKED) asks.shift()
    asks.push({ throughMs, heardMs: now, own })
    this.#rushes.set(domain, rushed(this.#rushes.get(domain), now, policy))
    void this.#members.on?.tags.asked(domain, by).catch(() => undefined)
    for (const listener of this.#askListeners) listener(domain, throughMs, own)
    return true
  }

  /**
   * This device's word for the state of `base` (`exportCheckpoint`), in its next vote: the checkpoint as others start from it, once enough of the log's
   * signers gave theirs. `bundle`: where its hints are. `picture`: the one made of this very state, which the vote names too. Null where this key signs no roots.
   */
  async signCheckpoint({ domain, throughMs, cut, stateRoot, before }: LogCheckpointBase, bundle?: LogCheckpoint['bundle'], picture?: BlobReference): Promise<LogCheckpoint | null> {
    const vote = await this.voteRoot(domain, { through: cut.throughMs, authority: cut.authorityMs, root: hexToBytes(stateRoot), ...(picture === undefined ? {} : { picture: hexToBytes(contentRootOf(picture)) }) })
    if (vote === null) return null
    const [opened] = await this.#entries.opened(votesDomain(domain), new Set([vote.id]))
    return { domain, throughMs, before, votes: [showRoot(opened!)], ...(bundle !== undefined ? { bundle } : {}), ...(picture !== undefined ? { picture } : {}) }
  }

  /**
   * `signCheckpoint`, and offer it to others once this device holds enough signers' votes for its root (`#finishCheckpoints`): with the
   * votes that came by the service or over links. Null until then.
   */
  async publishCheckpoint({ base }: Pick<LogCheckpointBundle, 'base'>, bundle?: LogCheckpoint['bundle'], picture?: BlobReference): Promise<LogCheckpoint | null> {
    const said = await this.signCheckpoint(base, bundle, picture)
    if (said === null) return null
    this.#madeCheckpoints.set(base.domain, { said, state: base.state?.hash ?? null, whole: false })
    return (await this.#finishCheckpoints(true)).find(c => c.domain === base.domain && c.throughMs === base.throughMs) ?? null
  }

  /** By domain, the last checkpoint this device made that isn't with the service yet: for lack of others' votes (`whole`), or of a connection. */
  readonly #madeCheckpoints = new Map<string, { readonly said: LogCheckpoint; readonly state: string | null; readonly whole: boolean }>()

  /**
   * Offer the checkpoints this device made and that enough signers now stand for: to linked devices at once, and to the service with all they
   * name. Nobody else counts the votes. One the service doesn't get stays for the next sync; `strict` throws what kept it from it.
   */
  async #finishCheckpoints(strict = false): Promise<readonly LogCheckpoint[]> {
    const out: LogCheckpoint[] = []
    for (const [domain, made] of [...this.#madeCheckpoints]) {
      let { said } = made
      if (!made.whole) {
        const whole = await this.#withVotes(said)
        if (whole === null) continue
        said = whole
        this.#madeCheckpoints.set(domain, { ...made, said, whole: true })
        this.notePeerCheckpoint(said)
      }
      out.push(said)
      if (this.host === null || !this.#online) continue
      try {
        await this.#uploadCheckpoint(said, made.state)
        if (this.#madeCheckpoints.get(domain)?.said === said) this.#madeCheckpoints.delete(domain)
      } catch (error) {
        throwHostFault(error)
        // What the service refuses it refuses again, and what another tab threw away stays away: the next one is made anew
        if (/^(?:CHECKPOINT_|CONTENT_MISSING:)/u.test(errorMessage(error))) this.#madeCheckpoints.delete(domain)
        if (strict && !this.#hasPeerNodes()) throw error
      }
    }
    return out
  }

  /** Votes came, however they came: one of them may be the last that `domain`'s checkpoint waits for. */
  #votesForCheckpoint(domain: string): void {
    if (this.#madeCheckpoints.get(domain)?.whole !== false) return
    void this.#whileRunning(async () => { await this.#finishCheckpoints() }).catch((error: unknown) => { throwHostFault(error); perfCount('session.checkpoint.not-finished') })
  }

  /** The checkpoints that wait for a service that is back (`#finishCheckpoints`), or whose votes came meanwhile. */
  async finishCheckpoints(): Promise<void> { if (this.#madeCheckpoints.size > 0) await this.#finishCheckpoints() }

  /** `said` with the votes of enough signers for its root, as far as this device holds them; null: too few. */
  async #withVotes(said: LogCheckpoint): Promise<LogCheckpoint | null> {
    const { domain, votes: own, picture, ...rest } = said, signers = this.#signers(), list = signers.lists.get(rootsList(signers.lists, domain)), named = rootNamed(own)
    if (list === undefined || named === null) return null
    const agreed = this.#votes.held(domain)?.latestRoot({
      under: signers.signers.step, enough: list.need, signers: new Map(Object.entries(list.signers).map(([by, { weight, until }]) => [by, { weight, untilMs: until * 60_000 }])),
      only: { through: named.cut.throughMs, authority: named.cut.authorityMs, root: named.stateRoot },
    }) ?? null
    if (agreed === null) return null
    const votes = (await this.#entries.opened(votesDomain(domain), new Set(agreed.votes))).map(showRoot)
    try {
      // The picture that enough of them name too
      const seen = checkRoot(signers, domain, votes, this.keyOf).picture
      return { domain, ...rest, votes, ...(picture !== undefined && seen !== null && contentRootOf(picture) === bytesToHex(seen) ? { picture } : {}) }
    } catch (error) { throwHostFault(error); return null }
  }

  /** Before anybody can start from it, all it names is there: a program can make content that no input declared. */
  async #uploadCheckpoint(checkpoint: LogCheckpoint, state: string | null): Promise<void> {
    const { bundle, picture, domain } = checkpoint
    if (state !== null) await this.publishState(domain, state)
    const roots = [...(picture === undefined ? [] : [contentRootOf(picture)]), ...bundle?.roots ?? []]
    if (roots.length > 0) await this.publishContent(roots)
    await this.#withHostClock(() => this.host!.publishCheckpoint(this.logId, this.#request('publish_checkpoint', this.logId, { ...checkpoint, state })))
    this.#at.startless = new Set([...this.#at.startless].filter(d => d !== domain))
  }

  /** The host in use has `domain` only from a signed state on, and nobody who comes now could start: the next state is owed at once. False while one made here waits for others' votes. */
  owesStart(domain: string): boolean { return this.#at.startless.has(domain) && !this.#madeCheckpoints.has(domain) }

  #keepBundle: KeepBundle | null = null
  /** `keep` puts the hints of a checkpoint where the readers of its domain find them. */
  keepsBundles(keep: KeepBundle): void { this.#keepBundle = keep }

  /** Makes this device's own picture of a domain at a cut, for a root it is about to stand for (`#standFor`). */
  #pictureAt: ((domain: string, throughMs: number) => Promise<BlobReference | undefined>) | null = null
  /** `make` gives the content of the picture of `domain` as of `throughMs`, where this device can tell. */
  makesPictures(make: (domain: string, throughMs: number) => Promise<BlobReference | undefined>): void { this.#pictureAt = make }

  readonly #wrongRoots: WrongRoot[] = []
  readonly #wrongRootListeners = new Set<(wrong: WrongRoot) => void>()

  /** The roots that enough of the log's signers signed and that this device's own reading of the log contradicts, oldest first. One of those signers lied, or lost its key. */
  get wrongRoots(): readonly WrongRoot[] { return this.#wrongRoots }

  onWrongRoot(listener: (wrong: WrongRoot) => void): () => void {
    this.#wrongRootListeners.add(listener)
    return () => { this.#wrongRootListeners.delete(listener) }
  }

  #noteWrongRoot(wrong: WrongRoot): void {
    if (this.#wrongRoots.some(w => w.domain === wrong.domain && w.stateRoot === wrong.stateRoot && w.throughMs === wrong.throughMs)) return
    this.#wrongRoots.push(wrong)
    for (const listener of [...this.#wrongRootListeners]) {
      try { listener(wrong) } catch { /* a listener's failure is its own */ }
    }
  }

  /** The roots that were compared with this device's own, and those that never can be. */
  readonly #compared = new Set<string>()

  /** How many roots that others signed were compared with this device's own. */
  get rootsCompared(): number { return this.#rootsCompared }
  #rootsCompared = 0

  /** Compare the roots that others signed with this device's own (`#compareRoots`), once nothing else goes on. */
  #compareSoon(): void {
    this.#due.in('compare', COMPARE_AFTER_MS, () => {
      // What it lacks today it may have at the next look
      void this.#whileRunning(() => this.#compareRoots()).catch((error: unknown) => { throwHostFault(error); perfCount('session.root.not-compared') })
    })
  }

  /**
   * Whether the entries come to the roots that others signed, for each cut up to which this device has them all. Whoever signed another
   * one said of the log what it doesn't hold (`wrongRoots`), and any one device that has the entries finds that out, on a page with one
   * signer as with a committee. Nothing waits for this. Of the past it folds one state at a time, the latest cut first.
   */
  async #compareRoots(): Promise<void> {
    if (this.#foreground > 0 || this.#folding.size > 0) { this.#compareSoon(); return }
    const { lists } = this.#signers()
    for (const domain of this.#allDomains()) {
      const signers = Object.entries(lists.get(rootsList(lists, domain))?.signers ?? {}).filter(([by]) => by !== this.identity.id)
      const given = new Map<string, { readonly at: GivenRoot; readonly by: string[] }>()
      for (const [by, { since, until }] of signers) for (const at of this.#votes.held(domain)?.rootsBy(by) ?? []) {
        if (at.under.number < since || Math.max(at.atMs, at.through) >= until * 60_000) continue
        const key = `${domain}\0${at.through}/${at.authority}/${at.root}`, one = given.get(key)
        if (one !== undefined) one.by.push(by)
        else if (!this.#compared.has(key)) given.set(key, { at, by: [by] })
      }
      for (const [key, { at, by }] of [...given].sort(([, a], [, b]) => b.at.through - a.at.through || b.at.authority - a.at.authority).slice(0, MAX_COMPARED)) {
        const own = await this.#rootAsOf(domain, at.through, at.authority)
        if (own === 'later') continue
        if (this.#compared.size >= MAX_ROOTS) this.#compared.clear()
        this.#compared.add(key)
        if (own.root !== null) this.#rootsCompared++
        if (own.root === at.root) await this.#standFor(domain, at)
        if (own.root !== null && own.root !== at.root) this.#noteWrongRoot({ domain, stateRoot: at.root, throughMs: at.through, authorityMs: at.authority, signedBy: by })
        if (own.folded) { this.#compareSoon(); return }
      }
    }
  }

  /** Give this device's vote to a root that another signer gave and that it found right, where it takes more than one: each of them has the checkpoint then. */
  async #standFor(domain: string, { under, through, authority, root }: GivenRoot): Promise<void> {
    const signers = this.#signers(), list = signers.lists.get(rootsList(signers.lists, domain)), book = this.#votes.held(domain), self = this.identity.id
    if (list === undefined || book === undefined || !Object.hasOwn(list.signers, self) || !sameStep(under, signers.signers.step)) return
    // It has said so already, or something of later
    if ([...book.rootsBy(self)].some(r => r.through >= through && sameStep(r.under, under))) return
    const weights = new Map(Object.entries(list.signers).map(([by, { weight, until }]) => [by, { weight, untilMs: until * 60_000 }]))
    if (book.latestRoot({ under, signers: weights, enough: list.need, only: { through, authority, root } }) !== null) return
    const picture = await this.#pictureAt?.(domain, through).catch((error: unknown) => { throwHostFault(error); return undefined })
    await this.voteRoot(domain, { through, authority, root: hexToBytes(root), ...(picture === undefined ? {} : { picture: hexToBytes(contentRootOf(picture)) }) })
  }

  /** The states taken on others' signatures that were looked at (`checkBases`). */
  readonly #basesSeen = new WeakSet<LogCheckpointBase>()
  /** The session that reads the log over again (`checkBases`). */
  #checking: LogSession | null = null
  readonly #historySeen = { undecidedAtMs: Number.NEGATIVE_INFINITY }

  /** Whether all of the authority is here, the votes on it too: its history is read with them, and shows that the state is right (`checkBases`). Only then can this device give the log to a host that has nothing of it. */
  get #rightsWhole(): boolean { return this.#checkpointBases.get(AUTHORITY_DOMAIN)?.signedBy === undefined }

  get #historyAccess(): AuthorityHistoryAccess {
    const session = this
    return {
      session, genesis: this.#genesis, seen: this.#historySeen, bases: this.#checkpointBases, domains: this.#domainSpecs, entries: this.#entries, store: this.#store,
      view: () => this.#authorityView,
      rights: () => this.#specOf(AUTHORITY_DOMAIN)!,
      online: () => this.#online,
      closing: () => this.#closing !== null,
      pull: from => this.#pull(AUTHORITY_DOMAIN, from),
      prewarm: (checks, priority) => this.#prewarm(checks, priority),
      readyFor: entries => this.#readyFor(entries),
      lacksHistory: domain => this.#lacksHistory(domain),
      interrupted: domain => this.#interrupted.has(domain),
      historyRead: lacked => {
        for (const listener of [...this.#historyListeners]) {
          try { listener() } catch { /* a listener's failure is its own */ }
        }
        // What they went on without is here: what waited is folded in, and they are decided. Nothing
        // waits for this here: whoever holds a domain may be waiting for the history
        if (lacked.length > 0) void Promise.all(lacked.map(d => this.#rebuildDomainEngine(d))).then(() => { this.#notifyChange(lacked) }).catch(() => undefined)
      },
      alone: () => {
        const modules = this.#modulePrograms?.options
        const alone = new LogSession({
          logId: this.logId, identity: this.identity, host: this.host, genesis: this.#genesis, now: this.#now, idlePrefetch: false,
          ...(modules !== undefined ? { modules: { cas: modules.cas, sandbox: modules.sandbox } } : {}),
          ...(this.#finalityJets !== undefined ? { finalityJets: this.#finalityJets } : {}),
        }, true)
        return {
          take: (entries, options) => alone.#takeEntries(AUTHORITY_DOMAIN, entries, 'peer', options),
          takeVotes: (entries, options) => alone.#takeVotes(AUTHORITY_DOMAIN, entries, 'peer', options),
          pull: () => alone.#pullAuthority(),
          view: () => alone.#ensureAuthorityView(),
          decided: () => alone.#decide(AUTHORITY_DOMAIN),
          close: () => alone.close(),
        }
      },
    }
  }

  /** Up to how many entries it reads to check a state (`checkBases`). Under more, the signatures stand. */
  checkEntries = Number.POSITIVE_INFINITY
  /** The domains whose own reading goes on behind the state they show, and how many entries it had when that state came (`LogSessionStore.setAside`). */
  readonly #setAside = new Map<string, number>()

  /**
   * The states taken on others' signatures alone that this device means to check, and how many entries it has to read for each. Of the authority a device that
   * governs the log reads all, however much it is: it would be the one to give a new host the log.
   */
  #unchecked(): { readonly domain: string; readonly base: LogBase; readonly entries: number }[] {
    return [...this.#checkpointBases].flatMap(([domain, base]) => {
      const entries = Math.max(1, (base.authority?.entryCount ?? base.log.count) - (this.#setAside.get(domain) ?? 0))
      const checks = entries <= this.checkEntries || (domain === AUTHORITY_DOMAIN && this.checkEntries > 0 && this.#store !== null && this.#mayRestore())
      return base.signedBy === undefined || this.#basesSeen.has(base) || !checks ? [] : [{ domain, base, entries }]
    })
  }

  /** How many entries `checkBases` would read, or 0 with nothing left to check. */
  entriesUnchecked(): number { return this.#unchecked().reduce((sum, { entries }) => sum + entries, 0) }

  /** Keep how far this device's own reading of `domain` has got, before a state through `throughMs` that others signed takes its place. */
  #setAsideFor(domain: string, throughMs: number): void {
    const start = this.#checkpointBases.get(domain), published = this.#publishedBase(domain)
    if (this.#store === null || this.#setAside.has(domain)) return
    // It started from such a state itself, and hasn't checked that one yet: the own reading begins with the log
    if (published?.signedBy !== undefined && !this.#basesSeen.has(published) && published.log.count <= this.checkEntries) return
    const { finalCount } = this.finality(domain)
    this.#setAside.set(domain, finalCount)
    this.#store.setAside(domain, start && loadAfter(start), throughMs, finalCount)
  }

  /**
   * Check the states that this device took on others' signatures, by the entries: a session of its own goes on where this device's own reading
   * stood (from the log's start where there was none), a piece at a time and only while nothing else goes on. What it reads stays in the store,
   * so it goes on from there after the app was closed. A state that comes out as it was signed is from then on this device's own word, and
   * the entries under it are here for whoever asks (`holdEarlier`). If another comes out, those who signed lied (`wrongRoots`), and this
   * device goes on from what the entries give. No verdict where the service doesn't have all of the entries any more, or a key
   * is missing here: then the signatures are all there is. Nothing waits for this, and it looks once at each.
   */
  async checkBases(): Promise<void> {
    const states = this.#unchecked()
    if (this.#checking !== null || this.host === null || states.length === 0) return
    perfCount('session.base.checked', states.length)
    // The authority's own history shows it, also where the votes that decided it are not given
    const authority = states.find(({ domain }) => domain === AUTHORITY_DOMAIN)
    if (authority !== undefined) {
      await this.#loadAuthorityHistory()
      if (this.#checkpointBases.get(AUTHORITY_DOMAIN) !== authority.base) return
      const own = unsigned(authority.base)
      this.#checkpointBases.set(AUTHORITY_DOMAIN, own)
      this.#store?.putCheckpointBase(AUTHORITY_DOMAIN, checkpointBaseRecord(own))
    }
    // Each piece in a session of its own: however long the history is, no more of it is in memory at once
    const { readOn } = await import('./own-reading.js')
    while (this.#checking === null && this.#closing === null && await readOn(this.#ownReading)) { /* The next piece */ }
  }

  /** Where the device has little room left, the entries go that it keeps for others alone (`leaveHistory`). */
  async makeRoom(): Promise<void> {
    if (this.#store !== null && this.#startedOwn.size > 0) await this.#whileOpen(async () => (await import('./own-reading.js')).makeRoom(this.#ownReading))
  }

  /** What own-reading.ts works on, which only loads when there is something to check. */
  readonly #ownReading: OwnReadingAccess = {
    session: this, setAside: this.#setAside, basesSeen: this.#basesSeen,
    unchecked: () => this.#unchecked(),
    own: () => ({ bytes: this.#bytes, store: this.#store, checkpointBases: this.#checkpointBases, startedOwn: this.#startedOwn, ownBases: this.#ownBases, groupKeys: this.#groupKeys, settledHistory: this.#settledHistory, closing: this.#closing !== null, holding: this.#holding }),
    open: (host, store, piece) => {
      const modules = this.#modulePrograms?.options
      const alone = this.#checking = new LogSession({
        logId: this.logId, identity: this.identity, host: this.#otherHost.host === undefined ? host : this.#firstHost, genesis: this.#genesis, now: this.#now, idlePrefetch: false,
        ...(store === undefined ? {} : { store }), ...(modules === undefined ? {} : { modules: { cas: modules.cas, sandbox: modules.sandbox } }), ...(this.#finalityJets === undefined ? {} : { finalityJets: this.#finalityJets }),
      })
      alone.#piece = piece
      // Its places in the store say which host they are of, like this one's
      if (this.#otherHost.host !== undefined) alone.#at = new AtHost(alone.#metered(host))
      return alone.#ownReading
    },
    closed: () => { this.#checking = null },
    start: async () => { await this.#restore(); await this.#members.loaded() },
    pull: async domain => { await (domain === undefined ? this.#pullAuthority() : this.#pullDomain(domain)) },
    waits: () => this.#closing !== null ? 'closed' : this.#savesData() ? 'saves data' : this.foregroundBusy || this.#pendingOutbox.length > 0,
    storageFree: () => this.#storageFree(),
    locked: (domain, run) => this.#withDomainLock(domain, run),
    ownBaseHolds: domain => this.#ownBaseHolds(domain),
    stateAsOf: (...args) => this.#stateAsOf(...args),
    rowsWithExports: (...args) => this.#rowsWithExports(...args),
    makeOwnBase: (...args) => this.#makeOwnBase(...args),
    noteWrongRoot: wrong => { this.#noteWrongRoot(wrong) },
    keepPast: base => { this.#keepPastCheckpoint(base) },
    refold: async (domain, base) => {
      this.#dropFolds(domain)
      this.#foldSnapshots.delete(domain)
      this.#store?.dropFoldSnapshot(domain)
      this.#startVotes(domain, base.throughMs)
      this.#startLane(domain, base)
      await this.#rebuildDomainEngineNow(domain)
    },
    saveFold: async domain => { this.#foldSaved.delete(domain); this.#captureFold(domain); await this.#saveFoldsWhole() },
  }


  /** What this device's own entries give as `domain`'s root at a cut. Null where they never will: they lie before what it started from, or what the state left out then is not known any more. `later`: not yet. */
  async #rootAsOf(domain: string, throughMs: number, authorityMs: number): Promise<{ readonly root: string | null; readonly folded: boolean } | 'later'> {
    const view = this.#authorityView, decided = this.#decisions.get(AUTHORITY_DOMAIN)?.finalThroughMs ?? null, never = { root: null, folded: false }
    const rights = () => this.#authorityRoots.rootOf(view!.atTime(throughMs).registers)
    if (domain === AUTHORITY_DOMAIN) {
      if (view === null || decided === null || decided < authorityMs) return 'later'
      return authorityMs < view.startsAtMs || (this.#checkpointBases.get(domain)?.throughMs ?? Number.NEGATIVE_INFINITY) >= throughMs || throughMs !== authorityMs ? never
        : { root: rights(), folded: false }
    }
    const state = await this.#stateAsOf(domain, throughMs, authorityMs)
    if (state === 'later' || state === null) return state ?? never
    const { engine, count, positionMs, folded } = state
    const exportedRows = engine.whole === engine ? await this.#rowsWithExports(domain, engine, positionMs) : null
    const root = exportedRows !== null ? this.#states.signedRoot(domain, exportedRows, positionMs, this.#logRows(domain, count)) : null
    return root === null && !folded ? 'later' : { root: root === null ? null : bytesToHex(root), folded }
  }

  /** The state after `domain`'s first `count` entries settled here, which are all up to a cut. `folded`: again, for this. Null and `later` as in `#rootAsOf`. */
  async #stateAsOf(domain: string, throughMs: number, authorityMs: number): Promise<{ readonly engine: DomainFoldEngine; readonly count: number; readonly positionMs: number; readonly folded: boolean } | 'later' | null> {
    const view = this.#authorityView, decided = this.#decisions.get(AUTHORITY_DOMAIN)?.finalThroughMs ?? null, never = null
    if (view === null || decided === null || decided < authorityMs) return 'later'
    if (authorityMs < view.startsAtMs || (this.#checkpointBases.get(domain)?.throughMs ?? Number.NEGATIVE_INFINITY) >= throughMs) return never
    // What was withdrawn since is in that state and not in this device's
    if (view.lastWithdrawalMs(domain) > authorityMs) return never
    return this.#withDomainLock(domain, async () => {
      const settled = this.#settledEngines.get(domain), rows = this.#settledHistory.get(domain) ?? [], through = this.#workedOut(domain)?.finalThroughMs ?? null
      if (settled === undefined || through === null || settled.applied !== rows.length || this.#lacksHistory(domain) !== null || this.#checkpointStale.has(domain)) return 'later'
      const chain = this.#laneRecord(domain) === undefined ? this.#checkpointBases.get(domain)?.log.chain ?? null : this.#lanes.chainRow(domain), ordered = chain?.throughMs != null
      if (ordered ? chain.atMs < throughMs : through < throughMs) return 'later'
      const count = ordered ? (chain.atMs === throughMs ? rows.length : 0) : rows.findLastIndex(r => (r.entry.head.at ?? 0) <= throughMs) + 1, now = count === rows.length
      // Where somebody orders the domain, or did, only the state as it stands is at hand
      if (!now && chain !== null) return never
      const positionMs = Math.max(throughMs, chain?.authorityMs ?? throughMs), at = now ? null : await (await this.#past()).foldAt(domain, { t: throughMs, id: 'g' })
      if (at !== null && at.pending !== null) return never
      const engine = await this.#caughtUp(at?.engine ?? settled.engine, domain, throughMs, positionMs)
      await engine.mergeAdds()
      return { engine, count, positionMs, folded: !now }
    })
  }

  /** Cache of materialized state-tree exports keyed by `(topicStateKey, exportName)`. */
  #exportCache: ExportCache | null = null

  /** Telemetry counters for state-tree export materialization cache hits/misses. */
  exportCacheStats(): ExportCacheStats { return this.#exportCache?.stats() ?? { hits: 0, misses: 0, size: 0 } }

  /** Read a materialized state-tree export value of a topic (hitting `ExportCache`). */
  async readExport(topic: string, exportName: string): Promise<unknown> {
    const domain = this.domainOf(topic)
    const engine = this.settledEngine(domain) ?? this.getEngine(domain)
    const rows = await this.#rowsWithExports(domain, engine, Number.MAX_SAFE_INTEGER)
    const data = rows.exports.get(topic)?.get(exportName)
    if (data === undefined) return undefined
    if (data.layout === 'value') return data.value
    return data.kind === 'list' ? data.records : Object.fromEntries(data.records)
  }

  /** Materializes any declared state-tree exports for `engine` at root/checkpoint time. */
  async #rowsWithExports(domain: string, engine: DomainFoldEngine, positionMs: number): Promise<DomainRows> {
    const programs = this.#modulePrograms
    const rows = engine.rows()
    if (programs === null || ![...rows.topics].some(topic => {
      const hash = rows.programs.get(topic), program = hash === undefined ? undefined : programs.get(hash, domain)
      return program !== undefined && !isBatch(program) && program.exports !== undefined
    })) return rows
    const { ExportCache, materializeDomainExports } = await import('./domain-exports.js')
    return materializeDomainExports(
      domain,
      rows,
      hash => programs.get(hash, domain),
      async (topic, queryName, input) => {
        const envelope = queryName === null ? input : (input !== null && typeof input === 'object' && !Array.isArray(input) && 'query' in (input as Record<string, unknown>) ? input : { query: queryName, arguments: input ?? {} })
        const answer = await this.#answerOfModule(engine, domain, topic, envelope, positionMs)
        return answer?.value ?? null
      },
      this.#exportCache ??= new ExportCache(),
    )
  }

  /** What a chain of steps shown to this device came to, where that is later than what its authority says. */
  #shownSigners: LogSigners | null = null

  /** Who signs for the log, by the last step known here. */
  #signers(): LogSigners {
    const own = signersOf(this.logId, this.#authorityView?.latest().registers ?? AuthorityRegisters.initial(authorityGenesisOf(this.#genesis)))
    return this.#shownSigners === null ? own : laterSigners(own, this.#shownSigners)
  }

  /**
   * Sign `root` as `domain`'s as of `root.through` (docs/FINALITY.md): in this key's one chain of votes there, and in one vote with
   * the listings due in the same moment. Null where this key signs no roots for the domain by the log's last step (its list
   * `roots`, which has nothing to do with who closes the domain), and while another session votes for it.
   */
  async voteRoot(domain: string, root: { readonly through: number; readonly authority: number; readonly root: Uint8Array; readonly picture?: Uint8Array }): Promise<OwnVote | null> {
    this.#assertOpen()
    if (!this.#votesRead) return null
    const vote = await this.#votes.vote(domain, atMs => {
      const registers = this.#authorityView?.latest().registers, lists = registers?.signerLists, signer = lists?.get(rootsList(lists, domain))?.signers[this.#votes.self]
      // One cut gets one root of a key (`TwoRoots`), also where a later build makes another of the same state
      for (const r of this.#votes.held(domain)?.rootsBy(this.#votes.self) ?? []) {
        if (r.through === root.through && r.authority === root.authority && sameStep(r.under, registers?.signers.step ?? NO_STEP) && r.root !== bytesToHex(root.root)) return null
      }
      return signer !== undefined && Math.max(atMs, root.through) < signer.until * 60_000 ? { root } : null
    })
    if (vote !== null) this.#votesGoOut()
    return vote
  }

  /**
   * Whether the votes of this key that others hold were read once: with a service, by a boot or a pull. A device whose store was lost would otherwise begin
   * a second chain, and so would a session that only reads on (`checkBases`) beside the one that votes.
   */
  get #votesRead(): boolean { return this.#piece === null && (this.host === null || this.#at.lastBoot !== null || this.#at.pulledVotes) }

  /** Why this device votes no more (`SessionVotes.error`), or why it only lists and closes and takes no part in agreeing (`SessionClosings.error`, `SessionPlaces.error`). Null while all is well. */
  get votingError(): string | null { return this.#votes.error ?? this.#members.on?.closings.error ?? this.#members.on?.places.error ?? null }

  #votesHost(store: BytesStore | null): SessionVotesHost {
    return {
      logId: this.logId, identity: this.identity, store, clock: { now: () => this.#now(), after: (ms, run) => systemClock.after(ms, run) },
      votesOn: domain => this.votesOn(domain),
      give: async (domain, entry, id) => {
        await this.#whileOpen(() => this.#entries.give(votesDomain(domain), entry))
        const copy = entryCopy(hexToBytes(id), null)
        if (this.#entries.row(votesDomain(domain), bytesToHex(copy))?.tagged === true) this.#members.on?.tags.send(domain, copy, entry)
      },
      onlyTagged: (domain, copy) => this.#entries.row(votesDomain(domain), copy)?.tagged === true,
      seal: async (domain, contents, id) => domainLabel(this.#specOf(domain)) === 'public' ? null : this.sealVote(domain, contents, id),
      under: () => { const step = this.#authorityView?.latest().registers.signers.step; return step === undefined ? NO_STEP : { number: step.number, hash: step.hash } },
      evidence: (domain, e) => { this.#verifiers.evidence(domain, e) },
    }
  }

  /** The author time this device signs a new fact of `domain` with: its clock, kept above all that voters have closed and its last write. */
  /** An explicit author time must not precede the genesis: every replica would refuse the fact (`before_genesis`). */
  #assertAfterGenesis(authorTimeMs: number): void {
    if (authorTimeMs < this.#genesis.createdAtMs) {
      throw new Error(`AUTHOR_TIME_BEFORE_GENESIS: ${authorTimeMs} precedes the log's creation at ${this.#genesis.createdAtMs}`)
    }
  }

  /**
   * An explicit author time must not precede the on-log binding of a topic the write commands: every
   * replica would refuse the command (`TOPIC_UNBOUND_AT_TIME`), so the caller hears it now.
   */
  #assertBoundAt(domain: string, topics: readonly string[], authorTimeMs: number): void {
    const bound = this.#authorityView?.boundSince(domain)
    for (const topic of topics) {
      const since = bound?.get(topic)
      if (since !== undefined && authorTimeMs < since) {
        throw Object.assign(new Error(`AUTHOR_TIME_BEFORE_BINDING: ${authorTimeMs} precedes the binding of ${topic} at ${since}`), { code: 'AUTHOR_TIME_BEFORE_BINDING' })
      }
    }
  }

  /** `late`: the entry of a write that came too late, and is dated anew now. */
  #authorNow(domain: string, late?: LogEntry): number {
    return this.#lastAuthored = this.#nextTime(domain, late)
  }

  #nextTime(domain: string, late?: LogEntry): number {
    const newest = this.#votes.held(domain)?.newestClosed() ?? Number.NEGATIVE_INFINITY
    // After every authority entry this device holds too: a write right after its author's admission
    // (or a key rotation) sorts after it, whatever the clocks
    // and never before the genesis, whatever this device's clock says (an entry dated before it is refused)
    return Math.max(this.#now() + this.#lead(domain, late), Number.isFinite(newest) ? newest + 1 : 0, this.#lastAuthored + 1, this.#newestAuthorityTime() + 1, this.#newestHeldTime(domain) + 1, this.#genesis?.createdAtMs ?? 0)
  }

  /**
   * By voter, how far its clock was ahead of this device's when an entry of this device reached it, counted from when that was sent (`noteVoterClock`).
   * `null`: the service's, which goes for a voter that said nothing yet. One that agrees with the dates says nothing.
   */
  readonly #voterOffsets = new Map<PrincipalId | null, number>()
  /** By domain, how much further ahead this device dates, since its entries came too late all the same. Less with each write that is taken. */
  readonly #margins = new Map<string, number>()
  /** When the last copies first went out from here. */
  readonly #sentAt = new Map<string, number>()
  noteSent(copies: readonly string[], atMs = this.#now()): void {
    for (const copy of copies.slice(-MAX_SENT_TIMES)) {
      const before = this.#sentAt.get(copy)
      if (before !== undefined && before <= atMs) continue
      if (this.#sentAt.size >= MAX_SENT_TIMES) this.#sentAt.delete(this.#sentAt.keys().next().value!)
      this.#sentAt.set(copy, atMs)
    }
  }

  /**
   * How far off its clock this device dates its entries of `domain`, so that they reach the voters when their clocks say the same: a slow line, a
   * clock that is behind and one that is ahead are one thing here. It suits as many voters as an entry needs, so one
   * whose clock is wrong moves nobody's dates.
   */
  #lead(domain: string, late?: LogEntry): number {
    const policy = this.#settlement(domain)
    if (policy === null) return 0
    // Until a voter says something, a clock that is far from the service's is a first guess
    const guess = Math.abs(this.#at.skewMs) > FAR_CLOCK_MS ? this.#at.skewMs : 0
    const voters = this.#voterOffsets.size === 0 && guess === 0 ? undefined : this.#votersNow(policy), margin = this.#margins.get(domain) ?? 0
    let lead = 0
    if (voters !== undefined) {
      const service = this.#voterOffsets.get(null) ?? guess, need = voteWeights(policy, voters).accept
      const offsets = voters.signers.map((by, i) => ({ ms: by === this.identity.id ? 0 : this.#voterOffsets.get(by) ?? service, weight: voteWeight(voters, i) })).sort((a, b) => a.ms - b.ms)
      let weight = 0
      lead = Math.min(policy.maxFutureSkewMs, offsets.find(o => (weight += o.weight) >= need)?.ms ?? 0)
    }
    const sentMs = late === undefined ? undefined : this.#sentAt.get(late.copy)
    // It came too late though it was dated by all that is known now: a voter gets it by somebody else, and says nothing about it
    if (sentMs === undefined || lead + margin > late!.head.at! - sentMs + CLOCK_NOISE_MS) return Math.round(lead + margin)
    const more = Math.min(policy.maxFutureSkewMs, Math.max(MIN_MARGIN_MS, 2 * margin))
    this.#margins.set(domain, more)
    return Math.round(Math.min(policy.maxFutureSkewMs, lead + more))
  }

  /** A write of this device was taken: a margin that was too large comes down again. */
  #easeMargin(domain: string): void {
    const ms = (this.#margins.get(domain) ?? 0) * 0.7
    if (ms <= CLOCK_NOISE_MS) this.#margins.delete(domain)
    else this.#margins.set(domain, ms)
  }

  /** Who votes under `policy` as of the latest authority held. */
  #votersNow(policy: ResolvedSettlement): SignerSegment | undefined {
    const view = this.#authorityView
    return view?.signerSegments(policy, view.startsAtMs === Number.NEGATIVE_INFINITY ? view.startsAtMs : view.startsAtMs + 1).at(-1)
  }

  /** The voter `by` (null: a service without a vote) had `atMs` on its clock when this copy came, which went out from here. A little off is as good as right: voters wait longer for what is on its way. */
  noteVoterClock(by: PrincipalId | null, copy: string, atMs: number): void {
    const sentMs = this.#sentAt.get(copy)
    if (sentMs === undefined) return
    const ms = atMs - sentMs
    this.#voterOffsets.set(by, Math.abs(ms) <= CLOCK_NOISE_MS ? 0 : ms)
  }

  /** What this voter tells `author`, who sent it these copies, where its date and this clock are apart: the newest one, and when it came. Null where they agree, or this device has no vote there. */
  clockApart(domain: string, copies: readonly string[], author: PrincipalId): { readonly copy: string; readonly at: number } | null {
    if (this.#votingPolicy(domain) === null) return null
    let out: { readonly copy: string; readonly at: number } | null = null, newest = Number.NEGATIVE_INFINITY
    for (const copy of copies) {
      const entry = this.#entries.entry(domain, copy), at = this.#knownSince.get(domain)?.get(copy)
      if (entry?.by !== author || at === undefined || entry.head.at! <= newest) continue
      newest = entry.head.at!
      out = Math.abs(at - newest) > CLOCK_NOISE_MS ? { copy, at } : null
    }
    return out
  }

  #lastAuthored = 0
  #newestAuthority = { version: -1, t: 0 }

  /** Per domain, the dates of this device's writes being written now (`commitAuthored`), and until when no vote of this device closes past them. */
  readonly #writing = new Map<string, Set<{ at: number; untilMs: number }>>()

  /**
   * This device's writes being written now and the peer entries being ingested, each settled when
   * it is stored or failed: `close` waits for them before it tears anything down.
   */
  readonly #running = new Set<Promise<void>>()

  /** Count an operation as running from its call on; the returned function ends it. */
  #startRunning(): () => void {
    let done!: () => void
    const running = new Promise<void>(resolve => { done = resolve })
    this.#running.add(running)
    return () => {
      this.#running.delete(running)
      done()
    }
  }

  #startWriting(domain: string, at: number, untilMs = Number.POSITIVE_INFINITY): WritingDate {
    let all = this.#writing.get(domain)
    if (all === undefined) this.#writing.set(domain, all = new Set())
    const dates = all, one = { at, untilMs }, ended = this.#startRunning()
    dates.add(one)
    return {
      still: () => one.untilMs > this.#now(),
      keep: () => {
        if (one.untilMs <= this.#now()) return false
        one.untilMs = Number.POSITIVE_INFINITY
        return true
      },
      take: date => { one.at = date; one.untilMs = Number.POSITIVE_INFINITY },
      free: () => { one.untilMs = Number.NEGATIVE_INFINITY },
      end: () => {
        dates.delete(one)
        if (dates.size === 0 && this.#writing.get(domain) === dates) this.#writing.delete(domain)
        ended()
      },
    }
  }

  /** The dates of this device's writes of `domain` still being written that no vote of its own may close past. */
  #writingNow(domain: string): readonly { readonly at: number; readonly untilMs: number }[] {
    return [...this.#writing.get(domain) ?? []].filter(({ untilMs }) => untilMs > this.#now())
  }

  /** The newest author time among the domain's entries this device holds: its writes sort after what it saw. */
  #newestHeldTime(domain: string): number {
    if (domain === AUTHORITY_DOMAIN) return 0
    let t = 0
    for (const f of this.#entries.known.get(domain)?.values() ?? []) if (f.head.at! > t) t = f.head.at!
    return t
  }

  #newestAuthorityTime(): number {
    const view = this.#authorityView
    if (view === null) return 0
    if (this.#newestAuthority.version !== view.version) {
      let t = 0
      for (const f of view.entries().values()) if (f.head.at! > t) t = f.head.at!
      this.#newestAuthority = { version: view.version, t }
    }
    return this.#newestAuthority.t
  }

  // --- This device's own fold, kept across reopen (log-session-fold-snapshot.ts) ---

  /** Folds reopened from the store, each tried once by its domain's first fold. */
  readonly #foldSnapshots = new Map<string, LogFoldSnapshot>()
  /** Domains whose fold changed since it was last saved. */
  readonly #foldCaptures = new Set<string>()
  /** The digests last saved for each domain (`settled live`), so an unchanged fold is not written again. */
  readonly #foldSaved = new Map<string, string>()
  /** The parts with outcomes last written for each domain: of its final fold, and of the one shown. */
  readonly #keptOutcomes = new Map<string, readonly [ReturnType<typeof outcomeParts>['made'], ReturnType<typeof outcomeParts>['made']]>()

  /** The states of the checkpoints a domain stands on or keeps, of the one it offers its peers, and of the one it made that waits for votes or the service: their parts stay. */
  #checkpointParts(domain: string): string[] {
    const base = this.#checkpointBases.get(domain), made = this.#madeCheckpoints.get(domain)?.state
    return [...(base === undefined ? [] : [base]), ...(this.#pastCheckpoints.get(domain) ?? [])].flatMap(c => c.state?.hash ?? []).concat(this.#peerCheckpoints.get(domain)?.bundle?.first ?? [], made ?? [])
  }

  #foldAuthority(): FoldAuthority | null {
    const view = this.#authorityView
    if (view === null) return null
    return { historyThrough: ms => view.historyThrough(ms) }
  }

  /**
   * The engines of this device's own fold of `domain`, when its digest matches what is held now:
   * the settled engine at its count of final entries and, when every final entry is in it, the live
   * engine at its count of provisional ones. A fold that no longer matches is discarded.
   */
  async #restoreFold(domain: string, base: LogCheckpointBase | undefined, final: readonly FoldItem[], provisional: readonly FoldItem[], fresh: () => Promise<DomainFoldEngine>): Promise<{
    readonly settled: DomainFoldEngine; readonly applied: number; readonly live?: { readonly engine: DomainFoldEngine; readonly count: number }
  } | null> {
    const snapshot = this.#foldSnapshots.get(domain)
    if (snapshot === undefined) return null
    this.#foldSnapshots.delete(domain)
    const authority = this.#foldAuthority(), { settled: s, own } = snapshot
    // It counts from this device's own base, if it names one. A session that holds the entries before that as well has what became of them from there
    const kept = own === undefined ? null : readCheckpointBaseRecord(own), before = own === undefined || base?.stateRoot === kept?.stateRoot ? 0 : own.count, from = before === 0 ? base : kept ?? undefined
    const earlier = before === 0 ? [] : await readEarlier(own!.earlier, hashes => this.#states.parts(domain).read(hashes))
    const ids = earlier?.flatMap(e => e.ids)
    if (authority === null || ids?.length !== before || before + s.count > final.length || !ids.every((id, i) => final[i]!.id === id) ||
        (before > 0 && authority.historyThrough(from!.positionMs) !== own!.authority) ||
        foldDigest(this.logId, domain, from, final.slice(before, before + s.count), s.count, authority) !== s.digest) {
      perfCount('session.fold-snapshot.discarded')
      return null
    }
    const earlierOutcomes = earlier!.flatMap(e => e.outcomes)
    const engineAt = async (part: FoldSnapshotPart, items: readonly FoldItem[]) => {
      if (part.count === 0 && items.length === 0) return fresh()
      const engine = this.#freshEngine(domain)
      const atMs = items.length > 0 ? positionOf(items[items.length - 1]!) : base !== undefined ? base.positionMs : 0
      await this.#syncBindings(engine, domain, atMs, this.#modulePrograms, true)
      const outcomes = readOutcomes(part.outcomes, await this.#states.parts(domain).read(part.outcomes))
      if (outcomes === null) return null
      // A part that is neither here nor to be had: the domain is folded again
      try { await this.#startFrom(engine, domain, part.state, atMs) } catch { return null }
      engine.restoreHistory({ outcomes: [...earlierOutcomes, ...outcomes] })
      await this.#registerStatePrograms(engine, domain)
      return engine
    }
    this.#states.parts(domain).resume(snapshot.size)
    const applied = before + s.count, settled = await engineAt(s, final.slice(0, applied))
    if (!settled) {
      // Whatever of it was read before the fault: the fold that comes now writes its state anew
      this.#states.forget(domain)
      perfCount('session.fold-snapshot.discarded')
      return null
    }
    let live: { engine: DomainFoldEngine; count: number } | undefined
    const l = snapshot.live
    // (Its digest names how many of its entries were final: an entry settled since then discards it too)
    if (l !== undefined && applied === final.length && l.count <= provisional.length) {
      const items = [...final, ...provisional.slice(0, l.count)]
      if (foldDigest(this.logId, domain, from, items.slice(before), s.count, authority) === l.digest) {
        const engine = await engineAt(l, items)
        if (engine) live = { engine, count: l.count }
      }
    }
    perfCount('session.fold-snapshot.restored')
    for (const e of earlier!) this.#restoreSteps(e.steps)
    this.#restoreSteps(snapshot.steps)
    return { settled, applied, ...(live !== undefined ? { live } : {}) }
  }

  /** Save this domain's fold shortly (`#saveFolds`): a rebuild or a write changed it. The longer it `took`, the sooner: a page that ends before folds it again. */
  #captureFold(domain: string, tookMs = 0): void {
    if (this.#store === null || this.#authorityView === null) return
    this.#foldCaptures.add(domain)
    this.#due.in('save', Math.max(0, SAVE_FOLD_MS - tookMs), () => { this.#saveFolds() })
  }

  /**
   * Write each changed domain's fold as it stands: its settled engine with the final entries it holds,
   * and the live fold over them when it holds every final entry and still stands under the authority
   * (a rebuild after an authority change captures again).
   */
  #saveFolds(): void {
    this.#due.drop('save')
    const authority = this.#foldAuthority(), cas = this.#modulePrograms?.options.cas
    for (const domain of this.#foldCaptures) {
      this.#foldCaptures.delete(domain)
      if (cas?.storing === true) {
        // It names results that are shown already and still being stored. If the page ends before, they are computed again
        const storing = cas.stored().then(whole => {
          if (whole) {
            this.#foldCaptures.add(domain)
            // It waited already. One that closes saves them itself
            if (this.#closing === null) this.#saveFolds()
          } else { perfCount('session.fold-snapshot.content-missing'); this.#noteUnsaved(domain, 'CONTENT_NOT_STORED') }
        }).finally(() => { this.#placing.delete(storing) })
        this.#placing.add(storing)
        continue
      }
      if (this.#foldBroken.has(domain)) { this.#saveAnew(domain); continue }
      try { this.#saveFold(domain, authority) } catch (error) {
        if (!(error instanceof ContentPlaceMissing)) { this.#foldNotSaved(domain, error); continue }
        // A private state names new content, which has to be sealed first: then the fold is saved as it stands by then
        const placing = this.#states.placeContent(domain).then(() => { this.#captureFold(domain) }, () => { perfCount('session.fold-snapshot.content-missing') })
          .finally(() => { this.#placing.delete(placing) })
        this.#placing.add(placing)
      }
    }
  }

  readonly #unsavedFolds = new Map<string, string>()
  readonly #unsavedFoldListeners = new Set<() => void>()
  /** Domains whose last save failed: what is in memory of their state's parts may be wrong. */
  readonly #foldBroken = new Set<string>()
  readonly #foldingAnew = new Map<string, Promise<void>>()

  /** By domain, why this device couldn't save its fold. The entries are all kept, and what is shown is right. Until a save succeeds the log opens slower here: from the last fold that was saved, or from the start. */
  get unsavedFolds(): ReadonlyMap<string, string> { return this.#unsavedFolds }

  onUnsavedFold(listener: () => void): () => void {
    this.#unsavedFoldListeners.add(listener)
    return () => { this.#unsavedFoldListeners.delete(listener) }
  }

  #noteUnsaved(domain: string, why: string | null): void {
    if (why === null ? !this.#unsavedFolds.delete(domain) : this.#unsavedFolds.get(domain) === why) return
    if (why !== null) this.#unsavedFolds.set(domain, why)
    for (const listener of [...this.#unsavedFoldListeners]) {
      try { listener() } catch { /* A listener's failure is its own */ }
    }
  }

  /** A fault of ours, which must end neither a process that has other logs too nor go unseen. */
  #foldNotSaved(domain: string, error: unknown): void {
    this.#foldBroken.add(domain)
    this.#foldSaved.delete(domain)
    this.#keptOutcomes.delete(domain)
    this.#noteUnsaved(domain, error instanceof Error ? error.message : String(error))
    reportFault(error)
  }

  /** Folds `domain` once more from its base and saves that. Where this fails too, the next change tries again, and nothing before it. */
  #saveAnew(domain: string): void {
    if (this.#closing !== null || this.#foldingAnew.has(domain)) return
    const run = this.#withDomainLock(domain, async () => {
      this.#foldBroken.delete(domain)
      this.#pastReads?.forget(domain)
      const release = this.#states.renew(domain)
      try { await this.#foldAnew(domain) } finally { release() }
      this.#captureFold(domain)
    }).catch((error: unknown) => { if (this.#closing === null) this.#foldNotSaved(domain, error) }).finally(() => { this.#foldingAnew.delete(domain) })
    this.#foldingAnew.set(domain, run)
  }

  /** Content being sealed or stored for folds that wait to be saved (`#saveFolds`). */
  readonly #placing = new Set<Promise<void>>()

  /** The folds that can be saved, with the content that some of them wait for. */
  async #saveFoldsWhole(): Promise<void> {
    this.#saveFolds()
    while (this.#placing.size > 0) {
      await Promise.all(this.#placing)
      this.#saveFolds()
    }
  }

  #saveFold(domain: string, authority: FoldAuthority | null): void {
    // Folding right now: the fold's end captures it again
    if (this.#folding.has(domain)) return
    const held = this.#liveFolds.get(domain)
    const cached = held?.settled
    // Folded under an authority since changed for its entries: the rebuild that change causes captures again
    if (authority === null || held === undefined || cached === undefined || this.#liveStanding(domain, held) !== held.items.length) return
    // A read failed while the last sums were made: the fold that tries again captures it
    if (cached.engine.whole !== cached.engine || held.engine.whole !== held.engine) return
    const from = this.#checkpointBases.get(domain)
    const lane = this.#laneRecord(domain), places = lane === undefined ? undefined : new Map(lane.order.map((id, i) => [id, { at: lane.cuts[i]!, ms: lane.times[i]! }]))
    const settledItems = positioned((this.#settledHistory.get(domain) ?? []).slice(0, cached.applied).map(r => ({ id: r.factId, t: r.entry.head.at!, ...places?.get(r.factId) })), placeAfter(from))
    if (settledItems.length !== cached.applied) return
    const standing = !this.#interrupted.has(domain)
      && cached.applied === (this.#settledHistory.get(domain)?.length ?? 0) && held.items.length > cached.applied
      && settledItems.every((r, i) => held.items[i]!.id === r.id) && this.#bindingsStand(domain, positionOf(held.items[held.items.length - 1]!))
    if (settledItems.length + (standing ? held.items.length - cached.applied : 0) < FOLD_SNAPSHOT_MIN_FACTS) return
    const { own, before } = this.#ownBaseFor(domain, settledItems, held, cached.engine)
    const base = own?.base ?? from, count = settledItems.length - before
    // An empty sync can capture the same fold again. Check its inputs before exporting
    // and hashing either engine's entire state (including process and filesystem data).
    const settledDigest = foldDigest(this.logId, domain, base, settledItems.slice(before), count, authority)
    const liveDigest = standing ? foldDigest(this.logId, domain, base, held.items.slice(before), count, authority) : undefined
    const key = `${settledDigest} ${liveDigest ?? ''}`
    if (this.#foldSaved.get(domain) === key) return
    // Nothing is settled yet: as of where the authority starts here
    const authorityStart = this.#authorityView!.startsAtMs, parts = this.#states.parts(domain), finalMs = settledItems.length > 0 ? positionOf(settledItems.at(-1)!) : Math.max(base?.positionMs ?? 0, authorityStart)
    const gone = new Set(settledItems.slice(0, before).map(r => r.id))
    const part = (digest: string, engine: DomainFoldEngine, count: number, atMs: number, which: 0 | 1): FoldSnapshotPart => {
      const { nodes, made } = outcomeParts(engine.listOutcomes().filter(o => !gone.has(o.factId)), this.#keptOutcomes.get(domain)?.[which])
      this.#keptOutcomes.set(domain, which === 0 ? [made, this.#keptOutcomes.get(domain)?.[1] ?? []] : [this.#keptOutcomes.get(domain)?.[0] ?? [], made])
      parts.put(nodes)
      return { count, digest, state: this.#states.save(domain, engine.rows(), atMs), outcomes: made.map(m => m.hash) }
    }
    const settled = part(settledDigest, cached.engine, count, finalMs, 0)
    const live = liveDigest === undefined ? undefined : part(liveDigest, held.engine, held.items.length - settledItems.length, Number.MAX_SAFE_INTEGER, 1)
    const snapshot: LogFoldSnapshot = { format: LOG_FOLD_SNAPSHOT_FORMAT, logId: this.logId, domain, ...(own !== undefined ? { own: own.record } : {}), settled, ...(live !== undefined ? { live } : {}),
      steps: this.#keepSteps((standing ? held.items : settledItems).slice(before)), size: parts.size }
    this.#store?.putFoldSnapshot(domain, snapshot)
    // The trees its results name, which the next page opens
    void this.#modulePrograms?.options.cas.keepWhole().catch(() => {})
    this.#foldSaved.set(domain, key)
    this.#noteUnsaved(domain, null)
    perfCount('session.fold-snapshot.saved')
    // The claims of this device's own writes go to the service after them
    const entries = this.#entries.known.get(domain), claimed = [...this.#ownUndecided.get(domain) ?? []].flatMap(id => { const entry = entries?.get(id); return entry === undefined ? [] : claimedContent(entry, domainLabel(this.#domainSpecs.get(domain))!) })
    // A live fold that isn't saved is folded anew soon, and saved then. Until then its parts are only in this store
    if (live !== undefined || held.items.length === cached.applied) this.#states.sweep(domain, finalMs, [...partsNamed(snapshot), ...this.#checkpointParts(domain), ...claimed], async () => await this.#store?.namedParts(domain) ?? [])
  }

  // --- This device's own base: where it starts a domain when it opens (`OwnBase`) ---

  /** Only of a session that reads the log over again (`checkBases`): the pages it takes before another goes on, and up to when each domain is wanted. No own base of it stands later (`#ownBaseAt`). */
  #piece: { readonly until: ReadonlyMap<string, number>; pages: number } | null = null

  /** The one each domain starts from next time, as last read or written. */
  readonly #ownBases = new Map<string, { readonly record: OwnBase; readonly base: LogBase }>()
  /** The domains this session started from one: which, and the published base under it. What lies before it is in the store alone (`holdEarlier`). */
  readonly #startedOwn = new Map<string, { readonly own: { readonly record: OwnBase; readonly base: LogBase }; readonly published: LogBase | undefined }>()

  /** The published checkpoint `domain` starts from, whatever base of its own this device put on it since. */
  #publishedBase(domain: string): LogBase | undefined {
    return this.#startedOwn.has(domain) ? this.#startedOwn.get(domain)!.published : this.#checkpointBases.get(domain)
  }

  /**
   * The base a fold of `settled` is kept over, and how many of those entries lie before it. A later one
   * is made once `OWN_BASE_EVERY` entries were settled after the last, of the kept copy of the fold
   * that leaves at least `OWN_BASE_TAIL` of them out, or of the final fold where none does.
   */
  #ownBaseFor(domain: string, settled: readonly FoldItem[], held: { readonly items: readonly FoldItem[]; readonly kept: readonly { count: number; engine: DomainFoldEngine }[] }, final: DomainFoldEngine): { readonly own: { readonly record: OwnBase; readonly base: LogBase } | undefined; readonly before: number } {
    const started = this.#startedOwn.get(domain)?.own
    let own = this.#ownBases.get(domain) ?? started, before = 0
    if (own !== undefined && own !== started) {
      const { last } = own.record
      before = own.base.withdrawn < this.#withdrawnNow(domain).size || this.#authorityView!.historyThrough(own.base.positionMs) !== own.record.authority ? 0
        : settled.findLastIndex(r => r.id === last) + 1
      // What it was made of folds another way now
      if (before === 0) own = started
    }
    const lane = this.#laneRecord(domain) !== undefined
    /** Where a base over the first `n` of them can end, or null. */
    const cutAfter = (n: number): number | null => { const [last, next] = [settled[n - 1]!.t, settled[n]!.t], at = this.#byTopic(domain) ? this.#cutBy(domain, next - 1) : last; return last < next && at >= last ? at : null }
    const copy = lane || !settled.every((r, i) => held.items[i]?.id === r.id) ? undefined
      : held.kept.findLast(k => k.engine.whole === k.engine && k.count > before && k.count <= settled.length - OWN_BASE_TAIL && cutAfter(k.count) !== null)
    if (settled.length - before >= OWN_BASE_EVERY * (lane || copy !== undefined ? 1 : 2)) {
      const count = copy?.count ?? settled.length
      const throughMs = copy === undefined ? this.#workedOut(domain)?.finalThroughMs ?? null : cutAfter(count)
      // Neither engine has the marks that withdrawn entries left after its last one
      const next = throughMs === null || this.#marksBetween(domain, settled[count - 1], { t: throughMs, id: 'g' }) ? null
        : this.#makeOwnBase(domain, settled.slice(before, count), count, copy?.engine ?? final, throughMs, own?.record)
      if (next !== null && next.base.throughMs <= (this.#piece?.until.get(domain) ?? Number.POSITIVE_INFINITY)) { own = next; before = count }
    }
    if (own === undefined) this.#ownBases.delete(domain)
    else this.#ownBases.set(domain, own)
    return { own, before }
  }

  /** The state of `engine`, which folded `count` entries since the base, the last of them `entries`, as this device's own base; null where something before the cut may still change. `rows`: its rows, with the exports where the root is compared with a signed one. */
  #makeOwnBase(domain: string, facts: readonly FoldItem[], count: number, engine: DomainFoldEngine, throughMs: number | null, before: OwnBase | undefined, rows = engine.rows()): { readonly record: OwnBase; readonly base: LogBase } | null {
    if (throughMs === null || (facts.length === 0 && before === undefined) || this.#entries.unread(domain) !== undefined || this.#at.prunedBehind.has(domain) || this.#rereading.has(domain) || this.#checkpointStale.has(domain) || this.#lacksHistory(domain) !== null || this.hasOwnUndecided(domain, throughMs)) return null
    const log = this.#logRows(domain, count), { cut, positionMs } = standingAt(this.#authorityView!, domain, throughMs, log)
    if (cut.authorityMs > (this.#decisions.get(AUTHORITY_DOMAIN)?.finalThroughMs ?? Number.NEGATIVE_INFINITY)) return null
    if (this.#lagsBehind(engine, domain, positionMs)) return null
    const state = this.#states.save(domain, rows, positionMs, log), base = baseOf(this.logId, domain, { stateRoot: state.root, cut }, { log, state, before: this.#votesBefore(domain, throughMs) })
    const earlier = earlierParts(facts.map(r => r.id), engine.listOutcomes(), ids => this.#keepSteps(ids.map(id => ({ id, t: 0 }))), before?.earlier)
    this.#states.parts(domain).put(earlier)
    const on = this.#publishedBase(domain)
    perfCount('session.own-base.made')
    return { base, record: { ...checkpointBaseRecord(base), on: on === undefined ? null : [on.throughMs, on.stateRoot],
      authority: this.#foldAuthority()!.historyThrough(positionMs), count: (before?.count ?? 0) + facts.length, last: facts.at(-1)?.id ?? before!.last, earlier: earlier.at(-1)?.hash ?? before!.earlier } }
  }

  /** The latest time up to `ms` that somebody can start `domain` from. */
  #cutBy(domain: string, ms: number): number { return this.#byTopic(domain) ? this.#members.on?.places.closingBy(domain, ms) ?? Number.NEGATIVE_INFINITY : ms }

  /** The votes on `domain` that whoever starts it at `throughMs` needs from before (`VoteBook.startAt`). */
  #votesBefore(domain: string, throughMs: number): EarlierVotes {
    const ids = new Set([...this.#votes.held(domain)?.startAt(throughMs) ?? [], ...endsIn(this.#finalityBindings(domain)).flatMap(end => (end.throughMs > throughMs ? end.votes : [])), ...this.#members.on?.closings.shows(domain, throughMs) ?? [], ...this.#members.on?.places.shows(domain, throughMs) ?? []])
    return ids.size === 0 ? [] : this.votesOn(domain).flatMap(({ id, copy, head }) => (ids.has(id) && head.at! <= throughMs ? [[head.at!, copy] as const] : []))
  }

  /** Whether the domain's own base still holds: nothing it was made of counts another way since, and its state is here. */
  async #ownBaseHolds(domain: string): Promise<boolean> {
    const own = this.#startedOwn.get(domain)?.own, view = this.#authorityView
    if (own === undefined) return true
    if (view === null || view.historyThrough(own.base.positionMs) !== own.record.authority || !this.#withdrawnSince(domain)) return false
    try { await this.#states.open(domain, own.base.state!); return true } catch { return false }
  }

  /** Whether all that the log withdrew of `domain` since its base was made is held here, so that none of it is in the base. */
  #withdrawnSince(domain: string): boolean {
    const withdrawn = this.#withdrawnNow(domain), since = withdrawn.size - (this.#checkpointBases.get(domain)?.withdrawn ?? 0)
    if (since <= 0) return true
    let held = 0
    for (const id of this.#entries.known.get(domain)?.keys() ?? []) if (this.#entries.outerIds(domain, id).some(alias => withdrawn.has(alias))) held++
    return held >= since
  }

  /** Whether entries of `domain` lie in this device's store that the session does not hold (`holdEarlier`). */
  lacksEarlier(domain: string): boolean { return this.#startedOwn.has(domain) }

  readonly #holding = new Map<string, Promise<void>>()

  /**
   * Hold the entries of `domain` that lie in this device's store before its own base as well: the
   * whole history as far as the device has it. An open session does without them; whoever asks for
   * what was before (a list of the history, a read of the past, a service that lost the log) waits for
   * this first. It costs what reading them costs. Nothing is folded again: what became of them was kept.
   */
  holdEarlier(name = ROOT_TOPIC): Promise<void> {
    const domain = this.domainOf(name)
    if (!this.#startedOwn.has(domain)) return Promise.resolve()
    let run = this.#holding.get(domain)
    if (run === undefined) this.#holding.set(domain, run = this.#whileOpen(() => this.#withDomainLock(domain, () => this.#holdEarlierNow(domain))).finally(() => { this.#holding.delete(domain) }))
    return run
  }

  /** Fold a domain again under its lock because an answer its folds used was false: that may stand in this device's own base too. */
  async #foldAnew(domain: string): Promise<void> {
    this.#dropFolds(domain)
    this.#foldSnapshots.delete(domain)
    if (this.#startedOwn.has(domain)) await this.#holdEarlierNow(domain, false)
    else await this.#rebuildDomainEngineNow(domain)
  }

  /** `holdEarlier`, under the domain's lock. `kept`: with what was kept of its folds. */
  async #holdEarlierNow(domain: string, kept = true): Promise<void> {
    const started = this.#startedOwn.get(domain), store = this.#store
    if (started === undefined || store === null) return
    if (kept) await this.#saveFoldsWhole()
    await store.flush()
    const { published } = started, rows = await store.domainRows(domain, published && loadAfter(published)), snapshot = kept ? await store.foldSnapshot(domain) : undefined
    const entries = rows.entries.flatMap(row => { const entry = this.#entries.row(domain, row.copy) === undefined ? keptEntry(row) : null; return entry === null ? [] : [{ row, entry }] })
    if (rows.votes.length > 0) await this.#entries.take(votesDomain(domain), rows.votes, 'store')
    await this.#readyFor(entries.map(({ entry }) => entry))
    // From here to the fold in one go: nobody sees half of it
    const known = this.#entries.known.get(domain)!
    this.#startedOwn.delete(domain)
    if (published === undefined) this.#checkpointBases.delete(domain)
    else this.#checkpointBases.set(domain, published)
    for (const map of [this.#cutReached, this.#decisions, this.#lanePositions]) map.delete(domain)
    this.#pastReads?.forget(domain)
    this.#forgetDecided(domain)
    this.#laneRuntime?.forget(domain)
    this.#startVotes(domain, published?.throughMs)
    if (published !== undefined) this.#startLane(domain, published)
    this.#restoreLanes(rows.certificates, new Map([[domain, rows.batches]]), new Map())
    for (const { row, entry } of entries) this.#entries.hold(domain, row, entry)
    for (const [id, origin] of rows.origins) if (known.has(id) && !this.#origins.has(id)) this.#origins.set(id, origin)
    const own = this.#ownBases.get(domain)
    this.#dropFolds(domain)
    if (own !== undefined) this.#ownBases.set(domain, own)
    if (snapshot !== undefined && readableFoldSnapshot(snapshot, this.logId, domain)) this.#foldSnapshots.set(domain, snapshot)
    perfCount('session.earlier.held', entries.length)
    await this.#rebuildDomainEngineNow(domain)
  }

  // --- The live fold, kept from one rebuild or write to the next ---

  /**
   * Per domain, what the live engine folded (every entry, in authored order, final or not), under
   * which authority (its entries and withdrawals), and copies of it every LIVE_KEEP_EVERY entries.
   * A rebuild goes on from it while what it folded is still the start of what is held; a write
   * after its last entry folds onto it directly.
   */
  readonly #liveFolds = new Map<string, {
    readonly engine: DomainFoldEngine
    readonly items: FoldItem[]
    readonly authorityVersion: number
    readonly authorityIds: ReadonlySet<string>
    readonly withdrawn: ReadonlySet<string>
    readonly kept: { count: number; engine: DomainFoldEngine }[]
    /** The settled engine the live fold went on from, and how many final entries it holds. */
    readonly settled: { readonly engine: DomainFoldEngine; readonly applied: number }
    /** The checkpoint base it started from (none: the domain's whole history). */
    readonly base: { readonly throughMs: number; readonly stateRoot: string } | undefined
  }>()
  /** Domains folding right now (between awaits of a rebuild or a write): not saved until done. */
  readonly #folding = new Set<string>()

  /** How often the folds of each domain, and of all of them (`''`), were dropped. A fold going on meanwhile may rest on what was dropped: it is not kept either. */
  readonly #dropped = new Map<string, number>()

  #foldDrops(domain: string): number {
    return (this.#dropped.get('') ?? 0) + (this.#dropped.get(domain) ?? 0)
  }

  /** Nothing goes on from what was folded of `domain` (every domain): the next fold starts from its base. */
  #dropFolds(domain?: string): void {
    this.#dropped.set(domain ?? '', (this.#dropped.get(domain ?? '') ?? 0) + 1)
    // A base of its own made from such a fold goes with it; the one the session started from stays
    for (const folds of [this.#settledEngines, this.#liveFolds, this.#tails, this.#ownBases]) if (domain === undefined) folds.clear(); else folds.delete(domain)
  }

  /** The entries of `domain` the log withdrew, as the latest authority says: they apply wherever an entry stands. */
  #withdrawnNow(domain: string): ReadonlySet<string> { return factsNamedIn(this.#authorityView?.latest().registers.withdrawn ?? new Map(), domain) }

  /** Whether the log withdrew the same entries of `domain` now as when `held` was folded. */
  #withdrawnAsIn(domain: string, held: { readonly withdrawn: ReadonlySet<string> }): boolean {
    const withdrawn = this.#withdrawnNow(domain)
    return withdrawn.size === held.withdrawn.size && [...withdrawn].every(id => held.withdrawn.has(id))
  }

  /**
   * How many of the kept live fold's entries still fold as they did under the authority as it is now:
   * those before the first authority entry added since (an entry folds under the authority as of its
   * author time). -1 when none do: the domain starts from another checkpoint base than the fold did
   * (an installed or rebased checkpoint: its state replaces everything before it), or the latest
   * withdrawals (they apply to every entry) changed.
   */
  #liveStanding(domain: string, held: FoldBasis): number {
    const view = this.#authorityView
    if (!sameCheckpointBase(held.base, this.#checkpointBases.get(domain))) return -1
    if ((view?.version ?? -1) === held.authorityVersion) return held.items.length
    if (view === null) return -1
    if (!this.#withdrawnAsIn(domain, held)) return -1
    let earliest = Infinity
    for (const [id, entry] of view.entries()) if (!held.authorityIds.has(id)) earliest = Math.min(earliest, view.positionOf(entry))
    let valid = held.items.length
    while (valid > 0 && positionOf(held.items[valid - 1]!) >= earliest) valid--
    return valid
  }

  /**
   * Whether the live engine's bindings in `domain` (brought to the latest after each rebuild) are
   * those as of `t`, its last entry's time: no binding in the domain came after it.
   */
  #bindingsStand(domain: string, t: number): boolean {
    const view = this.#authorityView
    if (view === null) return true
    const then = this.#bindingsAt(t), now = this.#bindingsAt(Number.MAX_SAFE_INTEGER)
    if (then === now) return true
    for (const [key, b] of now) if (b.domain === domain && then.get(key) !== b) return false
    return true
  }

  /**
   * Whether the live engine, whose last fact is `last`, can fold more: it runs what is bound now, and a batch program that took over since doesn't give its topics
   * back. One without a fact yet also goes on where all that came since is each topic's first program, bound by the time of `next`.
   */
  #liveStands(domain: string, last: FoldItem | undefined, next?: FoldItem): boolean {
    if (last !== undefined) return this.#bindingsStand(domain, positionOf(last))
    const since = this.#checkpointBases.get(domain)?.positionMs ?? Number.NEGATIVE_INFINITY, by = next === undefined ? Number.POSITIVE_INFINITY : positionOf(next)
    return [...this.#bindingsAt(Number.MAX_SAFE_INTEGER).values()].every(b => b.domain !== domain || b.sinceMs <= since || b.earlier === undefined && b.sinceMs <= by)
  }

  /**
   * Entries in log order onto an engine, as every fold of this session applies them: each judged by the
   * authority and the bindings as of its author time. Entries that share nothing run at once
   * (docs/PARALLEL_FOLDS.md). An engine holds one set of bindings at a time, so what follows a
   * rebind of the domain waits for what comes before it. Rejects with `FoldInterruptedError`,
   * `folded` counting from the first row.
   */
  async #foldRows(engine: DomainFoldEngine, domain: string, rows: readonly LogRow[], options: FoldRowsOptions = {}): Promise<readonly CommandOutcomeRecord[]> {
    const { programs = this.#modulePrograms, tried = new Set<string>() } = options
    const outcomes: CommandOutcomeRecord[] = []
    // What another tab deleted since: the reducers' workers must not count on it (`casId`). Once for
    // all rows, and not for none: each read waits behind the store's writes
    if (rows.length > 0) await programs?.options.cas.observeSweeps()
    let left: FoldRow[] | null = null
    for (let at = 0; at < rows.length;) {
      let next = at + 1
      // Whoever waits for this session gets a turn between two pieces, however much there is to fold
      if (at > 0) await new Promise<void>(resolve => { later(resolve, 0) })
      // Behind the final ones the dates begin again with a late write (`#lateRows`), and a mark goes by its date
      while (next < rows.length && next - at < FOLD_PIECE && !(rows[next]!.late === true && rows[next]!.t < rows[next - 1]!.t) && this.#sameBindings(domain, positionOf(rows[at]!), positionOf(rows[next]!))) next++
      const batch = rows.slice(at, next)
      try {
        // What withdrawn entries leave goes to their own places among them
        left ??= await this.#marksAfter(domain, options.after)
        await this.#syncBindings(engine, domain, positionOf(rows[at]!), programs)
        if (next === rows.length) options.last?.(positionOf(rows[at]!))
        this.#states.comesTo(domain, positionOf(rows[at]!), () => engine.rows())
        const last = batch.at(-1)!, marks = left.splice(0, left.findLastIndex(({ entry }) => compareAuthored(rowOf(entry), last) < 0) + 1)
        const placed = this.#placed(domain, batch, options), folding = marks.length === 0 ? placed : [...placed, ...marks].sort((a, b) => compareAuthored(rowOf(a.entry), rowOf(b.entry)))
        outcomes.push(...await this.#fold(engine, folding, tried, undefined, options.live === true ? domain : undefined))
      } catch (err) {
        if (!(err instanceof FoldInterruptedError)) throw err
        const folded = err.folded ?? { facts: 0, outcomes: [] }
        throw err.after({ facts: at + folded.facts, outcomes: [...outcomes, ...folded.outcomes] })
      }
      at = next
    }
    return outcomes
  }

  /** `rows` as the engine takes them: each at its own place in the log. */
  #placed(domain: string, rows: readonly LogRow[], options: Pick<FoldRowsOptions, 'live' | 'given' | 'committed' | 'shown'>): FoldRow[] {
    const view = this.#authorityView, tail = options.live === true ? this.#tailOf(domain) : undefined, lane = this.#laneRecord(domain)
    return rows.map(row => {
      const { id, entry, t, ms, late } = row, placeMs = positionOf(row), kept = late === true && this.guestAllowance(domain) !== null ? undefined : tail?.get(id)
      const taken = kept !== undefined && this.#placedAlike(domain, { id, t, ...kept }, row) ? kept.folded : options.given?.get(id)
      return {
        // It counts nowhere, so a guest has it to spend again
        entry, rules: this.#rulesAt(domain, { position: t, ...(ms === undefined ? {} : { placeMs }), dateMs: entry.head.at! }, late), placeMs, ...(ms === undefined ? {} : { atMs: ms }),
        ...(lane !== undefined && row.rank !== undefined ? { decidedMs: reachedBy(lane, row.rank) } : {}),
        ...(options.live === true && options.shown !== undefined ? { basis: view?.version ?? -1 } : {}),
        ...(taken !== undefined ? { folded: taken } : {}),
        // What this fold of the entry uses replaces what an earlier fold of it used
        ...(options.live === true ? { begin: () => { this.#factSteps.delete(id); this.#retries.begin(id, () => this.#programsAt(domain, t)) } } : {}),
        ...(options.shown !== undefined ? { shown: (o: readonly CommandOutcomeRecord[]) => options.shown!(row, o) } : {}),
        committed: folded => {
          // What is taken over ran no program: it was counted, and its steps kept, where it folded
          if (folded === taken) perfCount('session.live-fold.taken')
          else {
            // `#fold` counted the others
            if (taken !== undefined) this.#costs.add('foldedFacts')
            if (options.live === true) this.#foldedNow(domain, id)
          }
          options.committed?.(row, folded)
        },
      }
    })
  }

  #foldedNow(domain: string, id: string): void {
    this.#trialsHere?.offerAgain(domain, id)
    this.#foldMoved(domain)
    this.#keptSteps.delete(id)
    this.#keptOutputs.delete(id)
    this.#foldedHere.add(id)
    // It asked for these on a state that was not its own, ahead of its turn
    for (const table of this.#derivationTables.get(domain) ?? []) if (table.hasPending) table.endFold(new Set([id]))
  }

  /** The fold stopped before the first of `left`: only what that one waits for counts as pending. */
  #stoppedAt(domain: string, left: readonly FoldItem[], err: FoldInterruptedError): void {
    const [stop, ...rest] = left
    if (stop === undefined) return
    this.#foldedHere.add(stop.id)
    // Those that finished ahead keep theirs: they are not run again (`FoldRow.basis`)
    const engine = this.#engines.get(domain)?.ahead
    for (const { id } of rest) if (engine?.getOutcome(id, 0) === undefined) this.#factSteps.delete(id)
    for (const table of this.#derivationTables.get(domain) ?? []) if (table.hasPending) table.endFold(new Set(left.map(r => r.id)), stepsOf(err))
  }

  /** The number of the epoch of the group that reads `domain` at this time; null for a public one, and while there is none. */
  #epochAt(domain: string, atMs: number): number | null {
    const label = domainLabel(this.#domainSpecs.get(domain))
    const g = label === undefined || label === 'public' ? undefined : this.#authorityView?.atTime(atMs).registers.groups.get(label)
    return g?.epochs.get(g.currentEpoch) ?? null
  }

  /** Whether `domain`'s topics run the same bindings at both times, answering or stopped alike by the laws they are held to, and its state is written with the same key. */
  #sameBindings(domain: string, a: number, b: number): boolean {
    const view = this.#authorityView
    if (view === null || a === b) return true
    // Under another key a private state gets another root
    if (this.#epochAt(domain, a) !== this.#epochAt(domain, b)) return false
    const before = view.bindings(a), after = view.bindings(b)
    for (const [topic, { domain: of, laws, programHash }] of after) if (of === domain && laws !== undefined && view.unshown(topic, programHash, { position: a }) !== view.unshown(topic, programHash, { position: b })) return false
    if (before === after) return true
    for (const [topic, binding] of after) if (binding.domain === domain && before.get(topic) !== binding) return false
    for (const [topic, binding] of before) if (binding.domain === domain && !after.has(topic)) return false
    return true
  }

  /**
   * Whether an entry folds alike at both places: under the same bindings, and in a domain that batches order also with the same
   * rights and, where the time itself counts, at the same time. A batch gives an entry another place than its author's date did.
   */
  #placedAlike(domain: string, a: FoldItem, b: FoldItem): boolean {
    const from = positionOf(a), to = positionOf(b), view = this.#authorityView
    if (!this.#sameBindings(domain, from, to)) return false
    if (view === null || a.ms === b.ms && from === to) return true
    if (a.ms === undefined || b.ms === undefined) return a.ms === b.ms
    const registers = view.registersAt(from)
    if (registers !== view.registersAt(to)) return false
    return a.ms === b.ms || !this.#timeCounts(domain, a.id, to)
  }

  /** Whether what an entry comes to depends on the time of its batch: a batch program is told it, and it says in which window a guest's entry is counted. */
  #timeCounts(domain: string, id: string, placeMs: number): boolean {
    const entry = this.#entries.known.get(domain)?.get(id), view = this.#authorityView!
    if (entry === undefined || view.account(entry.by, placeMs) === undefined && !isJoined(view.registersAt(placeMs), entry.by)) return true
    const engine = this.#engines.get(domain)
    return entry.commands.some(({ topic }) => { const hash = engine?.programAt(topic); return hash === undefined || isBatch(this.#modulePrograms?.get(hash, domain)) })
  }

  /**
   * How many of `rows`, from the first, `items` folded in the same order and at an equal place (`#placedAlike`): a batch
   * that settles an entry gives it the batch's position, and the topic may have been bound anew before that.
   * Items without a time are settled ones, whose position never changes.
   */
  #foldedAlike(domain: string, items: readonly (FoldItem | { readonly id: string })[], rows: readonly FoldItem[]): number {
    let n = 0
    for (; n < items.length && n < rows.length; n++) {
      const item = items[n]!, row = rows[n]!
      if (item.id !== row.id || ('t' in item && (item.late !== row.late || !this.#placedAlike(domain, item, row)))) break
    }
    return n
  }

  #keepLive(domain: string, engine: DomainFoldEngine, rows: readonly FoldItem[], kept: { count: number; engine: DomainFoldEngine }[], settled: { readonly engine: DomainFoldEngine; readonly applied: number },
    under?: Pick<LiveRun, 'authorityVersion' | 'authorityIds' | 'withdrawn' | 'base'>): void {
    const view = this.#authorityView
    this.#liveFolds.set(domain, {
      engine, items: rows.map(itemOf), kept: keptLiveCopies(kept, rows.length), settled,
      // The authority its entries folded under: one that changed since is noticed (`#liveStanding`)
      authorityVersion: under?.authorityVersion ?? view?.version ?? -1,
      authorityIds: under?.authorityIds ?? new Set(view?.entries().keys() ?? []), withdrawn: under?.withdrawn ?? this.#withdrawnNow(domain),
      base: under === undefined ? this.#checkpointBases.get(domain) : under.base,
    })
  }

  /** What each domain's entries that are not final yet came to. */
  readonly #tails = new Map<string, FoldedTail>()

  /** `domain`'s tail, with only what the authority of now judges the same. */
  #tailOf(domain: string): FoldedTail {
    let tail = this.#tails.get(domain)
    if (tail === undefined) this.#tails.set(domain, tail = new FoldedTail())
    const view = this.#authorityView
    return view === null ? tail : tail.judgedBy(view.version, view.entries())
  }

  #keepFolded(domain: string, row: LogRow, folded: FoldedFact, authorityVersion: number): void {
    this.#tailOf(domain).put(row.id, folded, { at: positionOf(row), ms: row.ms }, authorityVersion, this.#decisions.get(domain)?.finalThroughMs != null)
  }

  #dropLive(domain: string): void {
    this.#liveFolds.delete(domain)
    this.#tails.delete(domain)
  }

  /** How many entries of the kept live fold are the start of `rows` and still fold as they did (-1: none, not even its base). */
  #liveValid(domain: string, held: FoldBasis, rows: readonly FoldItem[]): number {
    return Math.min(this.#foldedAlike(domain, held.items, rows), this.#liveStanding(domain, held))
  }

  /**
   * Where the kept live fold of `domain` can go on for `rows`. Its entries stay folded as far as they
   * are still the start of `rows` under the same bindings and no authority entry was added at or before
   * them (an entry folds under the authority as of its author time); the latest withdrawals apply to every entry, so a
   * change there keeps nothing. The live engine itself goes on when all of it stands and its
   * bindings (brought to the latest after each rebuild) are still those as of its last entry; else
   * its kept copy furthest along that stands.
   */
  #resumeLive(domain: string, rows: readonly FoldItem[], atLeast: number): { readonly count: number; readonly whole: boolean; engine(): DomainFoldEngine; readonly kept: readonly { count: number; engine: DomainFoldEngine }[] } | null {
    const held = this.#liveFolds.get(domain)
    if (held === undefined) return null
    const valid = this.#liveValid(domain, held, rows)
    if (valid < 0) return null
    const last = held.items[held.items.length - 1]
    if (valid === held.items.length && valid >= atLeast && this.#engines.get(domain) === held.engine && this.#liveStands(domain, last, rows[valid])) {
      return { count: valid, whole: true, engine: () => held.engine, kept: held.kept }
    }
    // Only copies of what still stands go on being kept
    const standing = held.kept.filter(k => k.count <= valid)
    const copy = standing.findLast(k => k.count >= atLeast)
    if (copy === undefined) return null
    return { count: copy.count, whole: false, engine: () => copy.engine.clone(), kept: standing }
  }

  /** The live folds going on, by domain. */
  readonly #runs = new Map<string, LiveRun>()

  /**
   * Start folding `todo` onto `from.engine`, which holds `from.items`. Returns at once: the run goes
   * on, entries may join it (`#join`), and `end` runs when nothing of it is left to fold.
   */
  #startRun(domain: string, from: { readonly engine: DomainFoldEngine; readonly items: readonly FoldItem[]; readonly visible: boolean; readonly behind?: string | undefined; readonly tried?: Set<string>; readonly drops?: number; readonly withdrawn?: ReadonlySet<string>; readonly finalCount: number }, todo: readonly LogRow[],
    committed: (run: LiveRun) => void, end: (run: LiveRun, stopped: FoldInterruptedError | null) => Promise<void> | void): LiveRun {
    const view = this.#authorityView
    let over!: () => void
    const run: { -readonly [K in keyof LiveRun]: LiveRun[K] } = {
      engine: from.engine, items: [...from.items, ...todo.map(itemOf)], committed: from.items.length,
      authorityVersion: view?.version ?? -1,
      authorityIds: new Set(view?.entries().keys() ?? []), withdrawn: from.withdrawn ?? this.#withdrawnNow(domain),
      base: this.#checkpointBases.get(domain), drops: from.drops ?? this.#foldDrops(domain), tried: from.tried ?? new Set(), visible: from.visible, ...(from.behind === undefined ? {} : { behind: from.behind }), boundAt: null,
      finalCount: from.finalCount,
      joined: new Set(), waiting: new Map(), over: new Promise<void>(resolve => { over = resolve }), done: Promise.resolve(),
    }
    this.#runs.set(domain, run)
    this.#runCommitted.set(run, committed)
    if (run.visible) this.#engines.set(domain, run.engine)
    run.engine.moved = () => { this.#foldMoved(domain) }
    this.#folding.add(domain)
    this.#idle?.preempt('all', 'finish')
    const work = async () => {
      let stopped: FoldInterruptedError | null = null
      try {
        run.joined.add(this.#foldRows(run.engine, domain, todo, { ...this.#runOptions(domain, run), after: from.items.at(-1), last: t => { run.boundAt = t } }))
        // An entry may join while the last of the others end
        while (run.joined.size > 0) {
          const [next] = run.joined
          try { await next } catch (err) {
            if (!(err instanceof FoldInterruptedError)) throw err
            stopped ??= err
          }
          run.joined.delete(next!)
        }
        run.boundAt = null
        if (run.halted === true) stopped = null
        if (stopped !== null) this.#stoppedAt(domain, run.items.slice(run.committed), stopped)
        await end(run, stopped)
      } catch (err) {
        // It stopped part way: nothing goes on from it
        this.#dropLive(domain)
        throw err
      } finally {
        // Dropped meanwhile, however it ended: nothing it left stays
        if (run.drops !== this.#foldDrops(domain)) { this.#dropLive(domain); this.#settledEngines.delete(domain) }
        this.#runs.delete(domain)
        this.#folding.delete(domain)
        run.engine.moved = null
        over()
        this.#foldMoved(domain)
      }
    }
    run.done = work()
    run.done.catch(() => undefined)
    return run
  }

  /**
   * `done`, the end of `run`, or sooner: once everything it holds now is folded and shown, while it
   * goes on with entries that joined since. Those may never stop coming.
   */
  #foldedThrough(domain: string, run: LiveRun, done: Promise<void>): Promise<void> {
    const last = run.items.at(-1)?.id
    if (last === undefined || run.committed === run.items.length) return done
    let at = run.committed, ended = false
    const shown = async (): Promise<void> => {
      // What is folded stays at its place: entries join behind it
      for (let passed = false; ;) {
        while (!passed && at < run.committed) passed = run.items[at++]!.id === last
        if (passed && run.committed < run.items.length) {
          // One that folds again what readers see is shown when it ends: nothing more joins it now
          if (!run.visible) await this.#inDomain(domain, () => run.over)
          return run.visible ? undefined : done
        }
        const moved = ended || this.#runs.get(domain) !== run ? undefined : this.#nextFoldMove(domain)
        if (moved === undefined) return done
        await moved
      }
    }
    done.then(() => { ended = true }, () => { ended = true })
    return Promise.race([done, shown()])
  }

  /** How often each domain's fold moved on, and who waits for it to. */
  readonly #foldMoves = new Map<string, { count: number; waiting: (() => void)[] }>()

  /**
   * `done`, the end of the fold going on in `domain`, or sooner: once every entry in it is shown except those that rest on writes of this device
   * whose programs still run. Whoever wrote one waits for it (`authorCommand`); no sync and no neighbour's entry does.
   */
  #foldedBesideOwn(domain: string, done: Promise<void>): Promise<void> {
    let ended = false
    const beside = async (): Promise<void> => {
      for (;;) {
        const run = this.#runs.get(domain)
        if (ended || run === undefined) return done
        if (this.#heldByOwn(domain)) return
        await this.#nextFoldMove(domain)
      }
    }
    done.then(() => { ended = true }, () => { ended = true })
    return Promise.race([done, beside()])
  }

  #foldMoved(domain: string): void {
    const moves = this.#foldMoves.get(domain)
    if (moves === undefined) { this.#foldMoves.set(domain, { count: 1, waiting: [] }); return }
    moves.count++
    for (const go of moves.waiting.splice(0)) go()
  }

  /** The next time the fold of `domain` going on finishes an entry or ends (undefined: none is going on). */
  #nextFoldMove(domain: string): Promise<void> | undefined {
    if (!this.#runs.has(domain)) return undefined
    const moves = this.#foldMoves.get(domain) ?? { count: 0, waiting: [] }
    this.#foldMoves.set(domain, moves)
    return new Promise(resolve => { moves.waiting.push(resolve) })
  }

  readonly #runCommitted = new WeakMap<LiveRun, (run: LiveRun) => void>()

  #runOptions(domain: string, run: LiveRun): FoldRowsOptions {
    return {
      live: true, tried: run.tried,
      committed: (row, folded) => {
        if (run.committed >= run.finalCount) this.#keepFolded(domain, row, folded, run.authorityVersion)
        run.committed++
        this.#claimsDue()
        this.#runCommitted.get(run)?.(run)
        if (!run.visible && row.id === run.behind) queueMicrotask(() => { this.#reveal(domain, run) })
      },
      shown: ({ id }, outcomes) => {
        if (!run.visible) return
        run.waiting.get(id)?.(outcomes)
        run.waiting.delete(id)
        this.#showRun(domain, run)
      },
    }
  }

  /** Readers go over to `run`, which holds what they saw so far: a long run in it keeps nothing else from them. */
  #reveal(domain: string, run: LiveRun): void {
    if (run.visible || this.#closing !== null || this.#runs.get(domain) !== run || run.drops !== this.#foldDrops(domain)) return
    run.visible = true
    this.#engines.set(domain, run.engine)
    for (const [id, tell] of run.waiting) {
      const outcomes = outcomesIn(run.engine.ahead, id)
      if (outcomes === null) continue
      run.waiting.delete(id)
      tell(outcomes)
    }
    this.#foldMoved(domain)
    this.#showRun(domain, run)
  }

  /** Tell the page what a fold still going on shows by now, a few times a second at most. */
  #showRun(domain: string, run: LiveRun): void {
    this.#due.in(`show ${domain}`, SHOW_RUN_MS, () => { if (this.#runs.get(domain) === run) this.#notifyChange([domain]) })
  }

  /**
   * Give the fold going on more entries, each at its place in the log. False when it cannot take them:
   * one belongs before an entry already folded, the authority or bindings changed for it, or it ends.
   */
  #join(domain: string, run: LiveRun, rows: readonly LogRow[]): boolean {
    if (run.boundAt === null || !run.engine.folding || run.drops !== this.#foldDrops(domain) || this.#liveStanding(domain, run) !== run.items.length) return false
    const last = run.items[run.committed - 1]
    if (rows.some(r => (last !== undefined && compareFolded(r, last) < 0) || !this.#sameBindings(domain, run.boundAt!, positionOf(r)))) return false
    // What a withdrawn entry leaves before one of them, and after all that this fold was given, is still to come
    if (rows.some(r => this.#marksBetween(domain, run.items.at(-1), r))) return false
    // The engine places an entry that joins by author time among those it has not folded: settled entries are not in that order
    if (rows.some(r => r.rank !== undefined) || run.items.slice(run.committed).some(r => r.rank !== undefined)) return false
    for (const row of rows) {
      let at = run.items.length
      while (at > run.committed && compareFolded(row, run.items[at - 1]!) < 0) at--
      run.items.splice(at, 0, itemOf(row))
    }
    const fold = this.#fold(run.engine, this.#placed(domain, rows, this.#runOptions(domain, run)), run.tried, undefined, domain)
    fold.catch(() => undefined)
    run.joined.add(fold)
    perfCount('session.live-fold.joined', rows.length)
    return true
  }

  /** The outcomes of an entry in `run`: once readers see it folded, or null when the run stopped before it. */
  #outcomeIn(domain: string, run: LiveRun, factId: string): Promise<readonly CommandOutcomeRecord[] | null> {
    const ended = async () => outcomesIn(run.engine.ahead, factId) ?? (run.halted === true ? await this.#outcomeAfter(domain, factId) : null)
    return Promise.race([new Promise<readonly CommandOutcomeRecord[]>(resolve => { run.waiting.set(factId, resolve); this.#foldMoved(domain) }), run.over.then(ended)])
  }

  /** The outcomes of an entry of this device whose fold made way for another: that one is under way, or starts here. */
  async #outcomeAfter(domain: string, factId: string): Promise<readonly CommandOutcomeRecord[] | null> {
    if (this.#closing !== null) return null
    const run = await this.#inDomain(domain, async () => {
      if (!this.#runs.has(domain)) await this.#foldHeld(domain)
      return this.#runs.get(domain)
    })
    if (run !== undefined) return this.#outcomeIn(domain, run, factId)
    const engine = this.#engines.get(domain)
    return engine === undefined ? null : outcomesIn(engine.ahead, factId)
  }

  /** Whether the fold going on in `domain` has nothing left but writes of this device whose programs run, and what rests on those. */
  #heldByOwn(domain: string): boolean {
    const run = this.#runs.get(domain)
    return run !== undefined && run.visible && run.waiting.size > 0 && run.engine.restsOn(new Set(run.waiting.keys()))
  }

  /** Domains whose fold made way for another that did not start yet: what is shown lacks writes held before now. */
  readonly #stoppedShort = new Set<string>()

  /**
   * For what the fold going on in `domain` cannot take: resolves once it is over. Where nothing is left of it but long runs of this
   * device it stops there, and the fold after it takes what those come to: they go on meanwhile, each once.
   */
  async #makeWay(domain: string): Promise<void> {
    const run = this.#runs.get(domain)
    if (run === undefined) return
    await this.#foldedBesideOwn(domain, run.over)
    if (this.#runs.get(domain) !== run) return
    run.halted = true
    this.#stoppedShort.add(domain)
    run.engine.halt()
    await run.over
  }

  /**
   * Fold an entry this device authored, held by now: joined to the fold going on, onto the live fold
   * when it sorts after everything that holds and that still stands, else by a rebuild from the
   * furthest kept engine. Briefly, under the domain's lock; `outcomes` follows when it is folded.
   */
  async #appendLive(domain: string, entry: LogEntry, factId: string): Promise<{ readonly outcomes: Promise<readonly CommandOutcomeRecord[] | null> }> {
    const t = entry.head.at!
    const [row] = positioned<LogRow>(this.#laneRecord(domain) === undefined ? [{ id: factId, entry, t }] : [{ id: factId, entry, t, ms: t }], this.#laneRecord(domain) === undefined ? undefined : this.#lanePositions.get(domain)) as [LogRow]
    const going = this.#runs.get(domain)
    if (going !== undefined && this.#join(domain, going, [row])) return { outcomes: this.#outcomeIn(domain, going, factId) }
    if (going !== undefined) {
      // Another fold takes it. Nobody waits for that under the lock, which other writes need
      return { outcomes: this.#makeWay(domain).then(() => this.#outcomeAfter(domain, factId)) }
    }
    const refold = async () => {
      this.#deferredFoldDomains.delete(domain)
      const { done } = (await this.#foldHeld(domain))!
      const run = this.#runs.get(domain)
      const engine = () => this.#engines.get(domain)!
      return { outcomes: run !== undefined ? this.#outcomeIn(domain, run, factId) : done.then(() => commandTopics(entry).flatMap((_, i) => engine().ahead.getOutcome(factId, i) ?? [])) }
    }
    if (this.#deferredFoldDomains.has(domain) || this.#stoppedShort.has(domain)) return refold()
    const held = this.#liveFolds.get(domain)
    if (held === undefined || this.#interrupted.has(domain)) return refold()
    const last = held.items[held.items.length - 1]
    const after = last === undefined || compareFolded(row, last) > 0
    // An entry without commands (one that carries claims for a command of the same time, say) alters zero reducer state, outcomes, or topic heads. Inserting it directly
    // at its canonical provisional position avoids a 50%-chance full domain rebuild on the writer.
    if (!after && commandTopics(entry).length === 0 && this.#liveStanding(domain, held) === held.items.length) {
      let insertAt = held.items.length
      while (insertAt > 0 && compareFolded(row, held.items[insertAt - 1]!) < 0) insertAt--
      if (insertAt >= held.settled.applied) {
        this.#foldedHere.add(factId)
        this.#keepLive(domain, held.engine, [...held.items.slice(0, insertAt), row, ...held.items.slice(insertAt)], held.kept.filter(k => k.count <= insertAt), held.settled)
        this.#afterAppend(domain)
        return { outcomes: Promise.resolve([]) }
      }
    }
    if (!after || this.#resumeLive(domain, [...held.items, row], held.items.length)?.whole !== true) return refold()
    const kept = [...held.kept]
    const run = this.#startRun(domain, { engine: held.engine, items: held.items, visible: true, finalCount: held.settled.applied }, [row],
      going => { if (going.committed % LIVE_KEEP_EVERY === 0) kept.push({ count: going.committed, engine: going.engine.clone() }) },
      async (going, stopped) => {
        this.#setInterruption(domain, stopped ?? await this.#mergeAdds([...kept.map(k => k.engine), going.engine]))
        this.#keepLive(domain, going.engine, going.items.slice(0, going.committed), kept, held.settled, going)
        this.#afterAppend(domain)
      })
    return { outcomes: this.#outcomeIn(domain, run, factId) }
  }

  /** Puts what entries added to topics of batch programs into them, as a state's root needs it: the earliest fold first, since the others go on from it. What stopped it, if anything did. */
  async #mergeAdds(engines: readonly DomainFoldEngine[]): Promise<FoldInterruptedError | null> {
    for (const engine of engines) if (engine.whole !== engine) {
      try { await engine.mergeAdds() } catch (error) {
        if (error instanceof FoldInterruptedError) return error
        throw error
      }
    }
    return null
  }

  /** What the live fold holds past the final entries, after a write went onto it. */
  #afterAppend(domain: string): void {
    const held = this.#liveFolds.get(domain)!
    const known = this.#entries.known.get(domain)!
    const liveFold = this.#shownFolds.get(domain) ?? { ...NOTHING_FOLDED, settledCount: held.settled.applied }
    this.#shownFolds.set(domain, { ...liveFold, provisional: held.items.slice(liveFold.settled.length).flatMap(r => known.get(r.id) ?? []) })
    this.#captureFold(domain)
    perfCount('session.live-fold.appended')
  }

  /** Bring the domain's fold to what is held, and wait for it; under the caller's `#withDomainLock`. */
  async #rebuildDomainEngineNow(domain: string): Promise<void> {
    return perfTimeAsync(`fold.rebuild:${domain}`, async () => { await (await this.#foldHeld(domain))!.done })
  }

  /** A write nobody was given, whose command a newer entry of this device carries: a sibling tab wrote it again. */
  #movedElsewhere(factId: string): boolean {
    return this.#unsent.has(factId) && this.revisedWrite(factId) !== undefined
  }

  /**
   * Of `rows`, which the signers refused, this device's writes that came too late and are still to be written again. They show until then, as what they
   * are: written here, and not final. So they stand behind all that is final, and before what was written later.
   */
  #lateRows(domain: string, rows: readonly LogRow[]): LogRow[] {
    const own = this.#ownUndecided.get(domain)
    return own === undefined ? [] : rows.filter(r => own.has(r.id) && this.#movable(domain, r.id)).map(r => ({ ...r, late: true as const }))
  }

  /** The held entries `domain` folds, in log order, and how many of them are final. */
  #heldRows(domain: string): { readonly rows: LogRow[]; readonly finalCount: number; readonly base: LogCheckpointBase | undefined; readonly decided: DomainDecisions | null } {
    const decided = this.#decide(domain)
    const decisions = decided?.decisions
    const through = decided?.finalThroughMs ?? null
    const base = this.#checkpointBases.get(domain), waits = this.#waitsThrough(domain)
    // A withdrawn entry never happened: the latest withdrawals apply wherever it stands
    const withdrawn = this.#withdrawnNow(domain)
    const lane = this.#laneRecord(domain)
    if (lane !== undefined) return { ...this.#laneRows(domain, lane, withdrawn), base, decided }
    const held: LogRow[] = [...this.#entries.known.get(domain)!]
      .map(([id, entry]) => ({ id, entry, t: entry.head.at! }))
      .filter(r => !withdrawn.has(r.id) && r.t > waits && !this.#movedElsewhere(r.id))
    const late = this.#lateRows(domain, held.filter(r => decisions?.get(r.id) === 'refused'))
    const rows = held.filter(r => decisions?.get(r.id) !== 'refused' && !(base && r.t <= base.throughMs))
    const again = this.#writtenAgain(rows.filter(r => decisions?.get(r.id) === undefined), [])
    const shown = again.size === 0 ? rows : rows.filter(r => !again.has(r.id))
    shown.sort(compareAuthored)
    // The final prefix: every entry at or before the cut is decided (refused ones are out) and held
    const finalCount = through === null ? 0 : shown.filter(r => r.t <= through).length
    if (late.length === 0) return { rows: shown, base, decided, finalCount }
    return { rows: positioned([...shown.slice(0, finalCount), ...[...shown.slice(finalCount), ...late].sort(compareAuthored)], placeAfter(base)), base, decided, finalCount }
  }

  /**
   * Of `open`, entries of others nobody decided yet, those their author has written again (the same request
   * for the same commands: something else under one name is a write of its own), by the newer copy held (among `open` or the `settled` ones): the signers refused the old one, and
   * their statement is only not here yet. A request then shows once while both copies are held.
   */
  #writtenAgain(open: readonly LogRow[], settled: readonly LogRow[]): ReadonlySet<string> {
    const copies = new Map<string, LogRow[]>()
    for (const row of [...open, ...settled]) {
      const request = row.entry.request?.id
      if (request === undefined) continue
      const same = copies.get(request)
      if (same === undefined) copies.set(request, [row])
      else same.push(row)
    }
    if (copies.size === 0) return NO_IDS
    const again = new Set<string>()
    for (const { id, entry, t } of open) {
      // This device's own: `#movedElsewhere`
      if (this.#origins.has(id)) continue
      if (entry.request !== null && copies.get(entry.request.id)?.some(c => c.t > t && c.entry.by === entry.by && commandIdOf(c.entry, 0) === commandIdOf(entry, 0)) === true) again.add(id)
    }
    return again
  }

  /** A lane domain's rows: the final entries in their settled order, then the held entries none has settled, by author time. */
  #laneRows(domain: string, lane: LaneRecord, withdrawn: ReadonlySet<string>): { readonly rows: LogRow[]; readonly finalCount: number } {
    const known = this.#entries.known.get(domain)!
    const base = this.#checkpointBases.get(domain), waits = this.#waitsThrough(domain)
    const from = placeAfter(base)
    const settled = lane.order.flatMap((id, rank) => { const entry = known.get(id); return entry === undefined || withdrawn.has(id) ? [] : [{ id, entry, t: entry.head.at!, at: lane.cuts[rank]!, ms: lane.times[rank]!, rank }] })
    const placed = new Set(lane.order), behind = base?.log.settled
    const tail: LogRow[] = [], refused: LogRow[] = []
    for (const [id, entry] of known) {
      const t = entry.head.at!
      if (placed.has(id) || withdrawn.has(id) || t <= waits || this.#movedElsewhere(id)) continue
      if (lane.decisions.get(id) === 'refused') { refused.push({ id, entry, t, ms: t }); continue }
      if (base !== undefined && t <= base.throughMs) continue
      if (behind?.has(id) === true) continue
      tail.push({ id, entry, t, ms: t })
    }
    const again = this.#writtenAgain(tail, settled)
    const rows = positioned<LogRow>([...settled, ...[...tail.filter(r => !again.has(r.id)), ...this.#lateRows(domain, refused)].sort(compareAuthored)], from)
    const last = rows[settled.length - 1]
    const position = last !== undefined ? { at: positionOf(last), ms: last.ms! } : from
    if (position === undefined) this.#lanePositions.delete(domain)
    else this.#lanePositions.set(domain, position)
    return { rows, finalCount: settled.length }
  }

  /** What `domain` shows is the same under these decisions: only up to when it is final, or what is refused, is another. */
  #showDecided(domain: string, decided: DomainDecisions | null): void {
    this.#shownFolds.set(domain, { ...(this.#shownFolds.get(domain) ?? NOTHING_FOLDED), decided })
    if (this.#evidenceMoved(domain)) this.#notifyChange([domain])
  }

  /**
   * Bring the domain's fold to what is held: `done` resolves when it is and the fold is at rest,
   * entries that joined it meanwhile included; `held` as soon as it is (`#foldedThrough`). Under the
   * domain's lock only until the fold goes on. Null when one goes on that cannot take the change: it
   * ends first.
   */
  async #foldHeld(domain: string): Promise<{ readonly done: Promise<void>; held?(): Promise<void> } | null> {
    this.#compareSoon()
    this.#wakeTouched()
    const rested = this.#resting.get(domain) === this.#cameTo(domain)
    this.#resting.delete(domain)
    const view = this.#authorityView
    const { rows, finalCount, base, decided } = this.#heldRows(domain)
    const going = this.#runs.get(domain)
    if (going !== undefined) {
      if (going.drops !== this.#foldDrops(domain)) return null
      const ids = new Set(going.items.map(r => r.id))
      const fresh = rows.filter(r => !ids.has(r.id))
      if (rows.length - fresh.length !== ids.size) return null
      // One found late stands elsewhere than it did
      if (fresh.some(r => r.late === true)) return null
      if (rows.some(r => r.rank !== undefined || r.late === true)) {
        // A batch settled meanwhile: the run goes on only while it folds in the new order, and takes
        // more entries only while none it still has to fold is settled
        if (this.#foldedAlike(domain, going.items, rows.filter(r => ids.has(r.id))) !== ids.size) return null
        const unfolded = new Set(going.items.slice(going.committed).map(r => r.id))
        if (fresh.length > 0 && rows.some(r => r.rank !== undefined && unfolded.has(r.id))) return null
      }
      if (fresh.length > 0 && !this.#join(domain, going, fresh)) return null
      if (fresh.length === 0 && this.#liveStanding(domain, going) !== going.items.length) return null
      // What turned final meanwhile is kept apart once the fold is at rest
      const done = going.done.then(() => {
        if ((this.#shownFolds.get(domain)?.settled.length ?? 0) < finalCount) return this.#rebuildDomainEngine(domain)
        this.#showDecided(domain, decided)
      })
      return { done, held: () => this.#foldedThrough(domain, going, done) }
    }
    this.#stoppedShort.delete(domain)
    // One that comes while this folds counts for none of it: the fold after it starts over
    const tip = this.#liveFolds.get(domain), drops = this.#foldDrops(domain), withdrawn = this.#withdrawnNow(domain)
    // A withdrawal takes an entry out of the final prefix too, whenever it came
    const before = this.#settledEngines.get(domain), cached = before !== undefined && this.#withdrawnAsIn(domain, before) ? before : undefined
    if (rows.length === 0 && this.#entries.known.get(domain)!.size === 0 && cached !== undefined && cached.applied === 0 &&
        tip !== undefined && tip.items.length === 0 && tip.authorityVersion === (view?.version ?? -1) &&
        !this.#interrupted.has(domain) && this.#engines.has(domain)) {
      this.#showDecided(domain, decided)
      this.#rest(domain, 0, 0, decided)
      return { done: Promise.resolve() }
    }
    this.#folding.add(domain)
    this.#idle?.preempt('all', 'finish')
    const beganMs = performance.now()
    try {
      const final = rows.slice(0, finalCount)
      const fresh = async () => {
        const engine = this.#freshEngine(domain)
        if (base) {
          await this.#syncBindings(engine, domain, base.positionMs, this.#modulePrograms, true)
          await this.#startFrom(engine, domain, base.state!, base.positionMs)
          await this.#registerStatePrograms(engine, domain)
        }
        return engine
      }
      const tried = new Set<string>()
      const prefetch = async (items: readonly LogRow[]) => {
        // Cold/multi-entry replay on a trusting replica: prefetch all shallow claim JSON nodes
        // (`outputRoot` & `readsRoot`, never RAM checkpoints or program closures) in one batched
        // `{ links: false }` round instead of one serial 2-hash HTTP RTT per claimed entry.
        const policy = this.#deriveOptions?.policy
        if (this.host === null || policy === undefined || policy.mode === 'execute') return
        // One claim's nodes its own step asks for, with one request too: asked for here first, those that nobody has would be asked for twice
        if (items.filter(r => claimed(r.entry)).length < 2) return
        const cas = this.#modulePrograms!.options.cas
        if (domainLabel(this.#domainSpecs.get(domain)) === 'public') {
          const claimRoots = resultRoots(items.map(r => r.entry), 1024)
          if (claimRoots.length > 0) await this.fetchContent(claimRoots, undefined, { links: false, isPublic: true }).catch(() => undefined)
          return
        }
        const sealed: (readonly [string, string])[] = []
        for (const { entry } of items) for (const claim of claimsIn(entry)) {
          const at = sealedClaim((claim.context as { readonly sealed?: unknown } | null)?.sealed), reads = (claim.context as { readonly reads?: unknown } | null)?.reads
          if (at === undefined || typeof reads !== 'string' || policy.trustedSigners !== '*' && !policy.trustedSigners.has(claim.signerHex) || !this.#claimAllowed({ signerHex: claim.signerHex, factId: entry.id })) continue
          for (const [ref, place] of [[claim.outputRoot, at[0]], [reads, at[1]]] as const) {
            const hash = tryParseCasRef(ref)
            if (hash !== null && sealed.length < 1024 && await cas.getRaw(hash) === null) sealed.push([hash, place])
          }
        }
        if (sealed.length > 0) await this.#fetchClaimNodes(domain, [], sealed)
      }
      const previous = this.#settledHistory.get(domain) ?? []
      const reuseCached = cached !== undefined && cached.applied <= finalCount &&
        previous.slice(0, cached.applied).every((e, i) => e.factId === final[i]?.id)
      // A first fold since reopening starts from this device's own fold when it still holds
      const kept = !reuseCached ? await this.#restoreFold(domain, base, final, rows.slice(finalCount), fresh) : null
      // The live engine goes on from the furthest engine that folded exactly these entries so far: the
      // live fold kept from the last rebuild or write, one of its kept copies, or the fold kept across
      // reopen. Whether an entry is final does not change what it folds to, so an entry folded live stays
      // folded when it turns final.
      const resumed = this.#resumeLive(domain, rows, 0)
      const starts: { readonly count: number; engine(): DomainFoldEngine | Promise<DomainFoldEngine>; readonly whole?: boolean }[] = [
        ...(kept?.live !== undefined ? [{ count: finalCount + kept.live.count, engine: () => kept.live!.engine }] : []),
        ...(resumed !== null ? [resumed] : []),
        ...(kept !== null ? [{ count: kept.applied, engine: () => kept.settled.clone() }] : []),
        ...(reuseCached ? [{ count: cached.applied, engine: () => cached.engine.clone() }] : []),
        { count: 0, engine: fresh },
      ]
      const start = starts.reduce((a, b) => b.count > a.count ? b : a)
      const tail = this.#tailOf(domain)
      // The final prefix is kept apart, for checkpoints and final reads: a copy of the live fold as it
      // passes the cut, or, where the live fold is past it already, the last one gone on with what
      // the live fold's entries came to
      let settled: { engine: DomainFoldEngine; applied: number } | null = null
      let interruption: FoldInterruptedError | null = null
      if (start.count >= finalCount) {
        // The live engine runs what is bound now: nothing may have been bound after the last final entry
        const lastFinal = final.at(-1), boundBefore = () => lastFinal !== undefined && [...view?.latest().registers.bindings.values() ?? []].every(b => b.domain !== domain || b.sinceMs <= positionOf(lastFinal))
        const from = reuseCached && cached.applied < finalCount && final.slice(cached.applied).every(r => tail.has(r.id))
          ? { engine: cached.engine, applied: cached.applied }
          : start.whole === true && start.count === finalCount && this.#programs.size === 0 && !this.#interrupted.has(domain) && !(reuseCached && cached.applied === finalCount) && boundBefore()
          ? { engine: (await start.engine()).clone(), applied: finalCount }
          : resumed?.kept.filter(k => k.count <= finalCount && k.count > (kept?.applied ?? (reuseCached ? cached.applied : -1))).map(k => ({ engine: k.engine.clone(), applied: k.count })).at(-1) ??
            (kept !== null ? { engine: kept.settled, applied: kept.applied } : reuseCached ? { engine: cached.engine, applied: cached.applied } : { engine: await fresh(), applied: 0 })
        if (from.applied === finalCount && !(reuseCached && cached.applied === finalCount)) perfCount('session.live-fold.promoted', finalCount - (reuseCached ? cached.applied : 0))
        const todo = final.slice(from.applied), again = todo.filter(r => !tail.has(r.id))
        await prefetch(again)
        if (again.length > 0) perfCount('session.live-fold.again', again.length)
        try { await this.#foldRows(from.engine, domain, todo, { live: true, tried, after: final[from.applied - 1], committed: () => { from.applied++ } }) }
        catch (err) {
          if (!(err instanceof FoldInterruptedError)) throw err
          interruption = err
          this.#stoppedAt(domain, todo.slice(err.folded?.facts ?? 0), err)
        }
        settled = from
      }
      // Where the final prefix stops, what does not rest on the entry it stopped at still folds and shows
      const engine = interruption !== null ? settled!.engine.clone() : await start.engine()
      const count = interruption !== null ? settled!.applied : start.count
      const todo = rows.slice(count)
      const onTip = start === resumed && resumed.whole && (rested || tip?.authorityVersion === (view?.version ?? -1))
      const copies = (resumed?.kept ?? []).filter(k => k.count <= count).slice()
      // `#keepLive` keeps only the last LIVE_KEPT_COPIES copies and the sparse ones, and a copy costs
      // O(entries folded) (its outcomes): a long refold copies only where a copy is still among them
      // once it completes
      const copyAt = (n: number, total: number) => (n % LIVE_KEEP_EVERY === 0 && n > total - LIVE_KEPT_COPIES * LIVE_KEEP_EVERY) || sparseLiveCount(n, total)
      await prefetch(todo)
      // Readers follow it unless it folds again what they already see: they go over from that in one step
      const visible = tip === undefined ? !this.#shownFolds.has(domain) : (start === resumed && resumed.whole) || count >= tip.items.length
      const seen = this.#shownFolds.get(domain), behind = tip?.items.at(-1)?.id ?? seen?.provisional.at(-1)?.id ?? seen?.settled.at(-1)?.factId
      const run = this.#startRun(domain, { engine, items: rows.slice(0, count), visible, behind, tried, drops, withdrawn, finalCount }, todo, going => {
        if (settled === null && going.committed === finalCount) settled = { engine: going.engine.clone(), applied: finalCount }
        if (copyAt(going.committed, going.items.length)) copies.push({ count: going.committed, engine: going.engine.clone() })
      }, async (going, stopped) => {
        interruption = stopped ?? interruption
        if (count < going.committed) perfCount(start !== resumed ? 'session.live-fold.refolded' : 'session.live-fold.extended', going.committed - count)
        settled ??= { engine: going.engine.clone(), applied: Math.min(going.committed, finalCount) }
        // Before the checkpoint that a boot is installing, whose bundle carries the programs, there is nothing to run them on
        if (view && !interruption && !this.#bindingsAfterCheckpoint.has(domain)) {
          try { await this.#syncBindings(going.engine, domain, Number.MAX_SAFE_INTEGER) }
          catch (err) {
            if (!(err instanceof FoldInterruptedError)) throw err
            interruption = err
          }
        }
        interruption = await this.#mergeAdds([...copies.map(k => k.engine), settled.engine, going.engine]) ?? interruption
        // A new key writes all of the state anew: for that it has to be here
        // Nothing settled: the state is as of its checkpoint, and never before the time the authority starts to answer here
        const finalMs = settled.applied > 0 ? positionOf(final[settled.applied - 1]!) : Math.max(base?.positionMs ?? 0, view?.startsAtMs ?? 0)
        for (const [engine, atMs] of [[settled.engine, finalMs], [going.engine, Number.MAX_SAFE_INTEGER]] as const) {
          if (this.#states.anew(domain, atMs)) await engine.hydrate().catch(() => { perfCount('session.state-key.waits') })
        }
        this.#settledEngines.set(domain, { ...settled, withdrawn })
        this.#settledFactIds.set(domain, new Set(final.slice(0, settled.applied).map(r => r.id)))
        const records = final.map(r => ({ factId: r.id, entry: r.entry }))
        this.#settledHistory.set(domain, records)
        if (this.#appStates.has(domain)) queueMicrotask(() => { this.#askAppState(domain) })
        const unchanged = onTip && going.committed === tip?.items.length && tip.settled.applied === settled.applied
        const stop = this.#setInterruption(domain, interruption)
        this.#engines.set(domain, going.engine)
        this.#keepLive(domain, going.engine, going.items.slice(0, going.committed), copies, settled, going)
        this.#tailOf(domain).only(new Set(going.items.slice(settled.applied).map(r => r.id)))
        this.#captureFold(domain, performance.now() - beganMs)
        const known = this.#entries.known.get(domain)!
        this.#shownFolds.set(domain, { decided, settled: records, settledCount: settled.applied, provisional: going.items.slice(finalCount, going.committed).flatMap(r => known.get(r.id) ?? []) })
        if (going.items.length === rows.length) this.#rest(domain, this.#entries.known.get(domain)!.size, settled.applied, decided)
        // A write of this device refused as late goes into the open window again; one refused for good is counted
        if (this.#sweepOwnWrites(domain).length > 0) this.#scheduleRequeue()
        else if (this.#ownUndecided.has(domain)) this.#releaseHeldBack(domain)
        // An entry turned final or refused, or the cut moved, with the state unchanged: what the state rests on did change.
        // A fold that stopped where it did before tells nobody anything
        if (this.#evidenceMoved(domain) || !unchanged || stop) this.#notifyChange([domain])
      })
      return { done: run.done, held: () => this.#foldedThrough(domain, run, run.done) }
    } catch (err) {
      this.#dropLive(domain)
      this.#folding.delete(domain)
      throw err
    }
  }

  // --- Reads of the past: folded lazily, never running a guest step ---

  /** Published checkpoints kept as starting points for reads of the past, by domain, oldest first. */
  readonly #pastCheckpoints = new Map<string, LogCheckpointBase[]>()

  #pastReads: PastReads | null = null
  /** Loaded with the first read of the past. */
  async #past(): Promise<PastReads> {
    const { PastReads } = await import(/*! @chronolog-lazy */ './past-reads.js')
    return this.#pastReads ??= new PastReads({
      session: this, entries: this.#entries, states: this.#states, costs: this.#costs, programs: this.#modulePrograms, derive: this.#deriveOptions, answers: this.#derivationAnswers,
      specs: this.#domainSpecs, engines: this.#engines, bases: this.#checkpointBases, published: this.#pastCheckpoints, startedOwn: this.#startedOwn, decisions: this.#decisions,
      settledEngines: this.#settledEngines, settledHistory: this.#settledHistory, liveFolds: this.#liveFolds, folding: this.#folding,
      view: () => this.#authorityView, createdAtMs: () => this.#genesis.createdAtMs,
      derivations: async () => { await this.#ensureDerivations(); return { module: this.#derivations!, claims: this.#derivationClaims! } },
      claimAllowed: claim => this.#claimAllowed(claim), fetchClaimNodes: (...args) => this.#fetchClaimNodes(...args),
      coverAuthority: (...args) => this.#coverAuthority(...args), domainOfFact: id => this.#domainOfFact(id),
      laneRecord: domain => this.#laneRecord(domain), laneRows: (...args) => this.#laneRows(...args), hasLanes: domain => this.#laneSegments(domain) !== null,
      withdrawnNow: domain => this.#withdrawnNow(domain), withdrawnAsIn: (...args) => this.#withdrawnAsIn(...args),
      foldedAlike: (...args) => this.#foldedAlike(...args), liveStanding: (...args) => this.#liveStanding(...args), liveStands: (...args) => this.#liveStands(...args),
      freshEngine: domain => this.#freshEngine(domain), syncBindings: (...args) => this.#syncBindings(...args), startFrom: (...args) => this.#startFrom(...args),
      registerStatePrograms: (...args) => this.#registerStatePrograms(...args), foldRows: (...args) => this.#foldRows(...args),
      evidenceOf: (...args) => this.#evidenceOf(...args), commitmentParts: (...args) => this.#computeCommitmentParts(...args),
    })
  }

  /**
   * A read of the state at a past moment: just after entry `factId` in this device's fold order, or
   * at time `atMs` (after every entry at or before it). Each domain is folded from the nearest engine
   * this device kept, its checkpoint or genesis, with the answers it recorded and the claims it
   * trusts: no guest step runs, a claimed step stays a claim, and a step neither answers shows as
   * pending (its domain stops before it). Content an entry needs is fetched as the fold asks for it.
   * The snapshot commits to the authority and bindings as of the moment, and not to local views,
   * so it equals what a replica that folded exactly up to the moment would show.
   *
   * Refuses with `TIME_TRAVEL_UNKNOWN_FACT` (no such entry here), `TIME_TRAVEL_BEFORE_HISTORY`
   * (before the log, or before a domain's checkpoint: that history is not held here) and
   * `TIME_TRAVEL_NO_ACCESS` (the entry is in a private domain this device could not read then, or
   * cannot now: `access` says which). Other private domains it cannot read are left out (`withheld`).
   */
  async snapshotAt(target: LogMomentTarget): Promise<LogMomentSnapshot> { return (await this.#past()).snapshotAt(target) }

  /**
   * A branch's base at a past moment: `domain` just after entry `factId`, folded as `snapshotAt`
   * folds it (nothing runs), with the log's own programs and latest bindings again, so the branch
   * runs as one from now does; and the fork base naming it (`ForkBase`: the final prefix through
   * a time every entry of which is at or before the moment, then the tail through it), which every
   * participant of a shared branch folds alike. Refuses as `snapshotAt` does, and with
   * `BRANCH_AT_PENDING` when a step at or before the moment cannot be answered without running it.
   */
  async branchBaseAt(name: string, target: { readonly factId: string }): Promise<BranchBase> {
    const domain = this.domainOf(name)
    return (await this.#past()).branchBaseAt(domain, target)
  }

  // --- The peer fabric's entry access (log-peer-entries.ts carries these over links) ---

  /** Negentropy items over every entry this device knows in `domain` (used with the service's reconciler). */
  exportNegentropyItems(domain: string): readonly NegentropyItem[] {
    this.#assertOpen()
    const known = this.#entries.known.get(domain)
    if (!known) return []
    return [...known.entries()].map(([factId, entry]) => ({
      timestamp: metadataHiddenAt(this, domain, entry.head.at!) ? 0 : entry.head.at!,
      id: factId,
    }))
  }

  /** Entries of private domains as received (their envelopes), by inner entry id, so a peer can be sent the ciphertext. */
  readonly #peerFactListeners = new Set<(event: PeerFactEvent) => void>()

  /**
   * Call `listener` when this device learns entries of a domain: `author` (its own new writes),
   * `service` (pulled or acknowledged), `peer` (from a link) or `store` (reopened). The peer fabric
   * pushes them to its links.
   */
  onPeerFacts(listener: (event: PeerFactEvent) => void): () => void {
    this.#assertOpen()
    this.#peerFactListeners.add(listener)
    return () => this.#peerFactListeners.delete(listener)
  }

  #emitPeerFacts(event: PeerFactEvent): void {
    if (event.copies.length === 0) return
    if (event.source === 'peer' || event.source === 'author') this.#linkNewsAt = Date.now()
    for (const l of this.#peerFactListeners) {
      try { l(event) } catch { /* A listener's failure is its own */ }
    }
  }

  #linkNewsAt = -Infinity

  /** Lockboxes a link brought for epochs this device's authority does not commit yet, by `group@epoch`. */
  readonly #heldPeerLockboxes = new Map<string, GroupLockbox>()
  readonly #peerKeyListeners = new Set<(keys: readonly { readonly group: string; readonly epoch: string }[]) => void>()

  /** Call `listener` when this device opens group keys a linked member sealed to it (`ingestPeerLockboxes`). */
  onPeerKeys(listener: (keys: readonly { readonly group: string; readonly epoch: string }[]) => void): () => void {
    this.#peerKeyListeners.add(listener)
    return () => this.#peerKeyListeners.delete(listener)
  }

  /**
   * Take lockboxes a linked member sealed to this device (the entry lane's `lockboxes`): each opens
   * with this device's keys and must hold the key the log commits for its epoch, as one fetched
   * from the service must (`#openLockbox`). No service request: a member who may key a group hands
   * the key over the link, and the service keeps its copy only for members it reaches offline.
   * `rejected` counts lockboxes for another recipient and keys the log does not commit (a forgery);
   * one this device cannot open (sealed to a wrap key it no longer uses) is noted in
   * `lockboxFailures`, and one for an epoch not on its authority yet waits for that entry. A fault of
   * this device while it opens one is thrown after the others were taken: the member sends it again.
   */
  async ingestPeerLockboxes(lockboxes: readonly GroupLockbox[]): Promise<{ readonly opened: number; readonly rejected: number }> {
    let rejected = 0, fault: HostFaultError | null = null
    const opened: { group: string; epoch: string }[] = []
    for (const lb of lockboxes) {
      if (lb.recipientHex !== this.identity.id || typeof lb.group !== 'string' || typeof lb.epoch !== 'string') { rejected += 1; continue }
      try {
        const result = await this.#openPeerLockbox(lb)
        if (result === 'opened') opened.push({ group: lb.group, epoch: lb.epoch })
        else if (result === 'forged') rejected += 1
      } catch (err) {
        fault ??= hostFaultIn(err)
        if (fault === null) throw err
      }
    }
    this.#emitPeerKeys(opened)
    if (fault !== null) throw fault
    return { opened: opened.length, rejected }
  }

  /** Whether the log says what a box must hold. */
  #logNames(lb: GroupLockbox): boolean {
    return isSeatGroup(lb.group) ? this.seatSecrets.names(lb.group) : this.#authorityView?.latest().registers.groups.get(lb.group)?.epochs.has(lb.epoch) === true
  }

  async #openPeerLockbox(lb: GroupLockbox): Promise<'opened' | 'held' | 'waiting' | 'unopened' | 'forged'> {
    if (this.getGroupKey(lb.group, lb.epoch)?.epoch === lb.epoch) return 'held'
    if (!this.#logNames(lb)) {
      // Bounded: one per group epoch, and only while the log has not committed it
      if (this.#heldPeerLockboxes.size < MAX_HELD_PEER_LOCKBOXES) this.#heldPeerLockboxes.set(`${lb.group}@${lb.epoch}`, lb)
      return 'waiting'
    }
    try {
      await this.#openLockbox(lb, lb.group, lb.epoch)
      return 'opened'
    } catch (err) {
      // It opened, but to a key (or pseudonym) the log does not commit: whoever sealed it forged it
      if (/^(?:LOCKBOX_COMMITMENT_MISMATCH$|GROUP_PSEUDONYM_NOT_ON_LOG:)/u.test(errorMessage(err))) return 'forged'
      throwHostFault(err)
      this.#lockboxFailures.set(`${lb.group}@${lb.epoch}`, errorMessage(err))
      return 'unopened'
    }
  }

  async #openHeldPeerLockboxes(): Promise<number> {
    if (this.#heldPeerLockboxes.size === 0) return 0
    const opened: { group: string; epoch: string }[] = []
    for (const [id, lb] of [...this.#heldPeerLockboxes]) {
      if (!this.#logNames(lb)) continue
      try {
        if (await this.#openPeerLockbox(lb) === 'opened') opened.push({ group: lb.group, epoch: lb.epoch })
      } catch { continue } // This device could not open it: it stays held for the next time
      this.#heldPeerLockboxes.delete(id)
    }
    this.#emitPeerKeys(opened)
    return opened.length
  }

  #emitPeerKeys(keys: readonly { readonly group: string; readonly epoch: string }[]): void {
    if (keys.length === 0) return
    for (const l of this.#peerKeyListeners) {
      try { l(keys) } catch { /* A listener's failure is its own */ }
    }
  }

  /** When this device last wrote an entry or took new entries or votes from a link (`Date.now()`). */
  get linkNewsAt(): number { return this.#linkNewsAt }

  readonly #heldForCheckpoint = new Set<string>()

  /**
   * Hold `domain` for its checkpoint: while held, the domain takes no entries from peers (a link
   * would otherwise hand an empty device the whole history before it read the boot answer's
   * checkpoint, and a domain holding entries no longer starts from one). The caller releases it once
   * it tried the checkpoint with the domain readable. Not the authority domain.
   */
  holdForCheckpoint(domain: string, held: boolean): void {
    if (domain === AUTHORITY_DOMAIN || !this.#domainSpecs.has(domain)) return
    if (held) this.#heldForCheckpoint.add(domain)
    else this.#heldForCheckpoint.delete(domain)
  }

  /** Whether `domain` is held for its checkpoint (`holdForCheckpoint`). */
  heldForCheckpoint(domain: string): boolean {
    return this.#heldForCheckpoint.has(domain)
  }

  /** The domains peers exchange: the application domains and the authority domain. */
  peerDomains(): DomainRecord[] {
    return [this.#specOf(AUTHORITY_DOMAIN)!, ...this.#domainSpecs.values()]
  }

  /** The domain's spec (the authority domain included), or undefined for an unknown domain. */
  peerDomain(domain: string): DomainRecord | undefined {
    return this.#specOf(domain)
  }

  /**
   * Where a comparison of `domain` with a peer has to begin for this device, and where it can: entries (`f`) and votes (`v`) dated after `need` it may
   * lack, those before `reach` it cannot give. Up to its final time it has every entry that counts. -1: from the start.
   */
  peerSpan(domain: string, set: 'f' | 'v'): { readonly need: number; readonly reach: number } {
    if (domain === AUTHORITY_DOMAIN) return { need: -1, reach: -1 }
    const floor = this.#checkpointBases.get(domain)?.throughMs ?? -1
    // A vote that waits for one before it: some are missing, however final the domain is
    const sure = (set === 'f' || (this.#votes.held(domain)?.wanted().length ?? 0) === 0) && !this.#rereading.has(domain) && this.#lacksHistory(domain) === null
    return { need: sure ? Math.max(floor, this.#decisions.get(domain)?.finalThroughMs ?? -1) : floor, reach: this.#publishedBase(domain)?.throughMs ?? -1 }
  }

  // --- Votes on a domain: entries in a form of their own (docs/ENTRY_FORMAT.md, `entry-log.ts`) ---

  readonly #entries: EntryLogs
  /** The whole key behind an id, as the signatures want it. */
  readonly keyOf: KeyOf = id => {
    const key = this.keys.get(id)
    if (key !== null) return key
    this.#learnPolicyKeys()
    return this.keys.get(id)
  }

  #policyKeysOf = -1

  /** Whoever orders a domain is named by the key itself, and need not be a device of the log, so nobody could be asked for that key: it stands here with the policy. */
  #learnPolicyKeys(): void {
    const version = this.#authorityView?.version ?? -1
    if (this.#policyKeysOf === version) return
    this.#policyKeysOf = version
    for (const domain of this.#allDomains()) for (const { verifier } of this.#finalityBindings(domain)) {
      if (isSequencePolicy(verifier.policy)) for (const { key } of sequenceMembers(verifier.policy)) this.keys.add(hexToBytes(key))
    }
  }

  #entryHost(): EntryLogHost {
    const specOf = (domain: string): DomainRecord | undefined => {
      const voted = votedOn(domain), spec = this.#specOf(voted ?? domain)
      return spec === undefined || voted === null ? spec : votesRecord(spec)
    }
    return {
      logId: this.logId,
      record: specOf,
      keyOf: this.keyOf,
      learn: (ids, keyOf, there) => {
        for (const id of ids) {
          if (there) this.#at.keys.add(bytesToHex(id))
          if (this.keys.stays(id)) continue
          const key = keyOf(id)
          if (key !== null) this.keys.add(key)
        }
      },
      seedOf: by => [this.identity, ...this.orderingKey === null ? [] : [this.orderingKey]].find(k => equalBytes(principalIdSync(hexToBytes(k.publicKeyHex)), by))?.signingSeed ?? null,
      groupKey: async (label, epoch, ask) => this.getGroupKey(label, epoch)?.key ?? (ask && this.#online
        ? await this.#obtainGroupKey(label, epoch).catch((err: unknown) => { throwHostFault(err); return null }) : null),
      newestKey: label => this.getGroupKey(label),
      isFuture: (domain, atMs) => this.#isFuture(votedOn(domain) ?? domain, atMs),
      // Of the authority everything is kept, whoever gives it: its history is asked for as soon as something older has to be judged
      behind: (domain, atMs) => votedOn(domain) === null && domain !== AUTHORITY_DOMAIN && atMs <= (this.#checkpointBases.get(domain)?.throughMs ?? Number.NEGATIVE_INFINITY),
      coming: async (domain, rows, checks) => {
        if (votedOn(domain) === null) await this.#storeHistoryFirst(domain, rows.map(row => row.at))
        await this.#prewarm(checks, 'ingest')
      },
      judge: (domain, entry, epoch, source) => this.#judge(domain, entry, epoch, source),
      ready: entries => this.#readyFor(entries),
      tried: async (domain, entries, from) => (await this.#trials()).tried(domain, entries, from),
      settled: (domain, copy, atMs) => this.#namedBy(domain, copy) !== null || this.#pastCut(domain, atMs),
      held: (domain, row, entry, isNew) => {
        this.#holdTag(domain, row.copy)
        if (this.#domainSpecs.has(domain)) this.#noteKnown(domain, row.copy)
        if (!isNew || entry === null || !this.#domainSpecs.has(domain)) return
        this.#noteOwnRequest(domain, entry)
        if (entry.request !== null) this.#written?.(entry.by, entry.request.id, entry.head.at!)
        this.#ingestClaims(domain, entry)
        if (this.#anybodyWrites(domain)) this.#spared.note(domain, this.#personOf(entry), entry.head.at!, entry.id)
      },
      again: (domain, entry, source) => {
        if (votedOn(domain) !== null) return
        if (source === 'service' && !this.#behindBase(domain, entry)) this.#refusedWrites.delete(entry.id)
        this.#noteHeld(domain, entry.id)
      },
      keep: (row, entry) => {
        const voted = votedOn(row.domain)
        if (voted !== null) this.#store?.putVote(voted, row)
        else if (entry === null) this.#store?.putWaiting(row)
        else this.#store?.putEntry(row, entry)
      },
      drop: (row, entry) => {
        const voted = votedOn(row.domain)
        if (voted !== null) this.#store?.deleteVote(voted, row)
        else if (entry === null) this.#store?.deleteWaiting(row)
        else this.#store?.deleteEntry(row, entry)
      },
      unreadable: (row, why) => { if (votedOn(row.domain) === null) this.#noteUnreadable(row, why) },
      stored: async () => { await this.#store?.flush() },
      taken: async (domain, copies, source, { from, results }) => {
        const cas = this.#modulePrograms?.options.cas
        if (cas !== undefined && results !== undefined && results.length > 0) await takeResults(cas, copies.flatMap(copy => this.#entries.entry(domain, copy) ?? []), results)
        if (domain === AUTHORITY_DOMAIN) await this.#authorityTook(copies)
        else if (source === 'service' || source === 'peer') for (const copy of copies) { const entry = this.#entries.entry(domain, copy); if (entry !== undefined) this.#noteHeld(domain, entry.id) }
        const out = domain === AUTHORITY_DOMAIN ? copies.filter(copy => !this.#asking.has(copy)) : copies
        if (out.length > 0) this.#emitPeerFacts({ domain, copies: out, source, ...(from !== undefined ? { from } : {}) })
      },
    }
  }

  /** What becomes of an entry that is signed and readable, by what this device knows of the log. */
  async #judge(domain: string, entry: LogEntry, epoch: string | null, source: EntrySource): Promise<Verdict> {
    const verdict = await this.#judgeRight(domain, entry, epoch, source)
    if (verdict !== 'take' || source === 'author' || !this.#overSpared(domain, entry, source)) return verdict
    return this.#pastCut(domain, entry.head.at!) ? 'leave' : 'try'
  }

  /** The entries of members for batch programs, of which so many may come to nothing (docs/BATCH_PROGRAMS.md#what-members-send). */
  readonly #spared = new SparedEntries()
  /** Whose entry it is: all devices of a person count together. */
  #personOf(entry: LogEntry): string { return this.#authorityView?.latest().registers.accountOf(entry.by) ?? entry.by }
  /** Whether so much of what this member sent that day came to nothing here that the next one is tried first. One that the log names is taken, whatever came of others. */
  #overSpared(domain: string, entry: LogEntry, source: EntrySource): boolean {
    if (votedOn(domain) !== null || !this.#anybodyWrites(domain)) return false
    const ahead = this.#engines.get(domain)?.ahead
    const cameOf = (id: string) => { const outcome = ahead?.getOutcome(id, 0); return outcome && outcome.status === 'accepted' }
    // The service holds back by itself what nobody named (`SPARED`), and gives each only once. A link can bring any number at once, and is asked again
    return this.#spared.spent(domain, this.#personOf(entry), entry.head.at!, cameOf, source === 'service') &&
      this.#authorityView!.latest().registers.programsDecide(domain, commandTopics(entry)) && ![entry.id, entry.copy].some(name => this.#namedBy(domain, name) === 'log')
  }

  /** The same by its author's right to write there alone. */
  async #judgeRight(domain: string, entry: LogEntry, epoch: string | null, source: EntrySource): Promise<Verdict> {
    if (votedOn(domain) !== null) return 'take'
    if (familyAdmission(entry, this.#genesis) !== null) return 'refuse'
    if (domain === AUTHORITY_DOMAIN || source === 'author') return 'take'
    if (this.#behindBase(domain, entry)) {
      // Votes list its copy without the date: it is known from here alone (`#hiddenDates`)
      if (metadataHiddenAt(this, domain, entry.head.at!)) this.#hiddenDates.set(domain, (this.#hiddenDates.get(domain) ?? new Map<string, number>()).set(entry.copy, entry.head.at!))
      return 'leave'
    }
    const named = this.#withoutRight(domain, entry) ? this.#namedBy(domain, entry.id) : 'log'
    if (named !== 'log') {
      // Past the votes or the batches on its time nobody counts it. Whoever reads a private domain and may not write there has no entry in it
      if (this.#pastCut(domain, entry.head.at!) || epoch !== null) return 'leave'
      // The service keeps those that a batch names, so that batch is on its way
      return named === null && source === 'service' && this.#laneRecord(domain) !== undefined ? 'unsettled' : 'try'
    }
    if (source === 'service') {
      // A write of this device the service refused on a retry, though an earlier attempt's answer was lost after it
      // stored it: the log holds it, as every replica will, so it is no refusal here
      this.#refusedWrites.delete(entry.id)
      return 'take'
    }
    // The service refused this device's own by the rights at its date, but it had its place in the order before, or got it since
    if (this.#isOrdered(domain, entry.id) && this.revisedWrite(entry.id) === undefined) { this.#refusedWrites.delete(entry.id); return 'take' }
    if (this.#refusedWrites.has(entry.id)) return 'leave'
    const view = this.#authorityView, at = entry.head.at!
    if (epoch === null || view === null) return 'take'
    if (at < view.startsAtMs) try { await this.#coverAuthority([], at) } catch { return 'later' }
    if (!this.#sealedTooOld(domain, entry.copy, epoch, at)) return 'take'
    // Whoever gave it may not have heard of the rotation, and a vote on it may still come; past the votes on its time nobody counts it
    return this.#pastCut(domain, at) ? 'leave' : 'unsettled'
  }

  /** Whether an entry's author has no right to write in `domain`, and only the programs there say what may come of it (docs/BATCH_PROGRAMS.md). */
  #withoutRight(domain: string, entry: LogEntry): boolean {
    const view = this.#authorityView
    if (view === null || view.writes(entry.by, domain)) return false
    return view.latest().registers.programsDecide(domain, commandTopics(entry))
  }

  /**
   * Who names an entry of `domain`, by its id or a copy: `log`, a vote that counts or a certificate; else the member whose batch is
   * being voted on; null: nobody.
   */
  #namedBy(domain: string, name: string): 'log' | object | null {
    if (this.#laneRuntime?.runtime.names(domain, name) === true || this.#votes.held(domain)?.lists(name) === true) return 'log'
    return this.#trialsHere?.proposedBy(domain, name) ?? null
  }

  #trialsLoad: Promise<SessionTrials> | null = null
  /** How this device takes entries of keys without a right, once loaded. */
  #trialsHere: SessionTrials | null = null
  #trials(): Promise<SessionTrials> {
    return this.#trialsLoad ??= trials().then(({ SessionTrials }) => this.#trialsHere = new SessionTrials(this.#trialsAccess))
  }

  /** Whether the programs of a domain decide themselves what a key may do. */
  #anybodyWrites(domain: string): boolean {
    return domain !== AUTHORITY_DOMAIN && this.#authorityView?.latest().registers.programsDecide(domain, null) === true
  }

  /** Ask the service for the entries that it can't judge and this device can (`LogService.takeOffers`); they come over the signal stream. `opened`: that stream is a new one. */
  async takeOffers(opened = false): Promise<void> {
    if (this.#trialsHere !== null || [...this.#domainSpecs.keys()].some(domain => this.#anybodyWrites(domain))) await (await this.#trials()).takeOffers(opened)
  }
  /** An entry the service handed on (`ENTRY_OFFER_SIGNAL`). */
  async ingestOffer(offer: EntryOffer): Promise<void> { await (await this.#trials()).ingestOffer(offer) }
  /** Somebody judges again what the service can't. Whether a write of this device waited for that. */
  votersCame(): boolean { return this.#trialsHere?.votersCame() === true }
  /** Whether a write of this device that went to voters goes again with the next sync. */
  offersDue(): boolean { return this.#trialsHere?.offersDue() === true }

  /** Ask the links for what was let go here and is named since. */
  #askAgain(domain: string): void {
    const copies = this.#entries.listedAgain(domain)
    if (copies.length > 0) for (const link of this.#committeeLinks) link.askEntries(domain, copies)
  }

  /**
   * Whether this copy is sealed under an epoch before the group's newest at its time (a rotation that removed a reader came first), or
   * one a reader's `until` passed before it. The service refuses it, and no link's word is enough for it either: its writer seals it
   * again (`sealForNow`), which makes another copy. Judged at the entry's time, the same on every device: one written before the
   * rotation still passes on, as the history it is. One that a vote lists or a batch names counts all the same: whoever signed that had it before the rotation came.
   */
  #sealedTooOld(domain: string, copy: string, epoch: string, atMs: number): boolean {
    const view = this.#authorityView
    if (view === null || atMs < view.startsAtMs) return false
    const label = domainLabel(this.#specOf(domain))!
    return (!this.#sealsAt(label, epoch, atMs) || epochReaderExpired(authorityGenesisOf(this.#genesis), view.registersAt(atMs), label, epoch, atMs)) && this.#votes.held(domain)?.lists(copy) !== true && !this.#isOrdered(domain, this.#entries.entry(domain, copy)?.id ?? copy)
  }

  /** Whether `domain` is final through `atMs` here. */
  #pastCut(domain: string, atMs: number): boolean { return atMs <= (this.#decisions.get(domain)?.finalThroughMs ?? Number.NEGATIVE_INFINITY) }

  /** By private domain, the epochs that what is held there was looked at for. */
  readonly #sealedFrom = new Map<string, string>()

  /** The authority went on: after a rotation, what was sealed too late for the readers before it is sealed again where it is this device's, and waits where links brought it. */
  #heedRotation(domain: string): void {
    const label = domainLabel(this.#specOf(domain))!, named = [...this.#authorityView?.latest().registers.groups.get(label)?.epochs.keys() ?? []], epochs = named.join()
    if (epochs === (this.#sealedFrom.get(domain) ?? named[0] ?? '')) return
    this.#sealedFrom.set(domain, epochs)
    this.#entries.setAside(domain, (copy, epoch, atMs) => this.#sealedTooOld(domain, copy, epoch, atMs))
    this.#sealWaiting(label)
  }

  /** Whether the log takes a write of `atMs` under this epoch of a group: the one that was the newest then, or a later one. */
  #sealsAt(label: string, epoch: string, atMs: number): boolean {
    const view = this.#authorityView
    return view === null || sealsAt(view.latest().registers.groups.get(label), view.registersAt(atMs).groups.get(label), epoch)
  }

  /**
   * Keep a vote on `domain` that one of this device's keys signed (`encodeEntry`, or `encodeSentEntry` in a private
   * domain), then give it to the links and the service. It is durable here once this resolves; what the service did not
   * get goes with the next sync.
   */
  giveVote(domain: string, entry: Uint8Array): Promise<void> {
    return this.#whileOpen(async () => {
      await this.#entries.give(votesDomain(domain), entry)
      this.#votesGoOut()
    })
  }

  /** Sends the votes without waiting: what the service did not get goes with the next sync. */
  #votesGoOut(): void {
    void this.#whileRunning(() => this.#sendVotes()).catch(() => undefined)
  }

  /** A vote's contents (`entryContents`) sealed for the readers of `domain` under the newest key held, or null while this device has none. */
  async sealVote(domain: string, contents: Uint8Array, id: Uint8Array): Promise<EntrySealing | null> {
    const label = domainLabel(this.#specOf(domain))
    if (label === undefined || label === 'public') throw new Error(`VOTE_NOT_SEALED: everybody reads ${domain}`)
    const newest = this.getGroupKey(label)
    return newest === null || this.#votesOpenly(domain) ? null : sealFor(label, newest.key, contents, id)
  }

  /** The votes on `domain` held here whose signature holds and that this device can read, in no order. */
  votesOn(domain: string): readonly LogEntry[] { return this.#entries.of(votesDomain(domain)) }

  /** Drop these copies of votes on `domain`, here and in the store: no link is offered them any more. */
  forgetVotes(domain: string, copies: readonly string[]): void {
    this.#assertOpen()
    this.#entries.forget(votesDomain(domain), copies)
  }

  /** Calls `listener` with votes as they come, from wherever, or once they can be read. */
  onVotes(listener: (domain: string, votes: readonly LogEntry[]) => void): () => void {
    this.#assertOpen()
    return this.#entries.on((domain, votes) => { const on = votedOn(domain); if (on !== null) listener(on, votes) })
  }

  async #sendVotes(): Promise<void> {
    const { host } = this
    if (host === null || !this.#online) return
    await this.#entries.send({
      one: (domain, items) => this.#submitEntries(domain, items),
      all: async entries => {
        const taken = await this.#withHostClock(() => host.submitTogether(this.logId, { entries: entries.map(e => this.#withoutKnown(e)) }))
        // Refused, each goes by itself and hears what is wrong with it, a key the service lacks too
        if (taken.ok) for (const [i, { copy, wants }] of taken.entries.entries()) {
          this.#handIn(entries[i]!.domain, copy, entries[i]!.entry)
          this.#noteThere(entries[i]!)
          if (wants !== undefined) await this.#giveWanted(votedOn(entries[i]!.domain)!, wants)
        }
        return taken.ok
      },
    })
  }

  // --- What links tell each other of (`have`) ---

  /** Those of them that this device lacks. */
  peerMisses(domain: string, set: 'f' | 'v', copies: readonly string[]): string[] {
    return copies.filter(copy => !this.#entries.knows(set === 'v' ? votesDomain(domain) : domain, copy))
  }
  /** What a link was asked for a moment ago: no other is asked meanwhile. */
  readonly peerAsked = new Set<string>()
  /** Whether all of these are here by way of links alone, and none is by `peer`, who gives its own to everybody at once. */
  cameByLinks(domain: string, set: 'f' | 'v', copies: readonly string[], peer: PrincipalId | undefined): boolean {
    return copies.every(copy => this.#entries.cameByLink(set === 'v' ? votesDomain(domain) : domain, copy, peer))
  }

  /** What this device can give of the votes on `domain` dated after `fromMs`. */
  peerVoteItems(domain: string, fromMs = -1): NegentropyItem[] { return this.#entries.items(votesDomain(domain)).filter(item => item.timestamp > fromMs) }
  /** The whole keys of who signed `entries`, votes among them, each once, as far as this device has them. */
  signersKeys(entries: readonly Uint8Array[]): WholeKey[] { return signerKeys(entries, this.keyOf) }

  /** The votes from before the state this device starts from that it still lacks: that state names them, and no comparison goes back so far. */
  peerVotesBefore(domain: string): string[] {
    const held = new Set(this.votesOn(domain).map(v => v.copy))
    return (this.#checkpointBases.get(domain)?.before ?? []).flatMap(([, copy]) => (held.has(copy) ? [] : [copy]))
  }
  /** The votes that these on `domain` follow. */
  votesAfter(domain: string, copies: readonly string[]): string[] {
    return copies.flatMap(copy => { const vote = this.#entries.entry(votesDomain(domain), copy), before = vote === undefined ? null : idBefore(vote); return before === null ? [] : [bytesToHex(before)] })
  }
  /** The votes on the authority that somebody needs to go by these on `domain` (`Vote.signs`). */
  peerVotesSigning(domain: string, copies: readonly string[]): string[] { return domain === AUTHORITY_DOMAIN ? [] : this.#entries.signing(votesDomain(domain), copies) }
  /** Those votes. `asks`: a device that asks for them by name. One that decides the domain with this one also gets those that only tags show, and the ones right before each. */
  peerVotes(domain: string, copies: readonly string[], asks?: PrincipalId): Uint8Array[] {
    const together = asks !== undefined && this.#members.on?.tags.companions(domain).includes(asks) === true
    return together ? this.#entries.withThoseBehind(votesDomain(domain), copies) : this.#entries.bytes(votesDomain(domain), copies)
  }

  /** Take votes a peer sent, each checked as from anybody. */
  ingestPeerVotes(domain: string, votes: readonly Uint8Array[], options: TakeOptions = {}): Promise<PeerIngestResult> { return this.#takePeerVotes(domain, votes.map(entry => ({ entry })), options) }
  #takePeerVotes(domain: string, votes: readonly IncomingEntry[], options: TakeOptions = {}): Promise<PeerIngestResult> { return this.#withPeerVotes(domain, () => this.#takeVotes(domain, votes, 'peer', options), options.from) }
  /** Run `take`, and decide `domain` anew if votes counted by it that didn't before. */
  #withPeerVotes<T>(domain: string, take: () => Promise<T>, from?: TakeOptions['from']): Promise<T> {
    return this.#whileOpen(() => this.#whileRunning(async () => {
      if (this.#specOf(domain) === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
      const result = await take()
      if (this.#votesMoved.delete(domain)) {
        this.#emitEvidence([domain], from)
        await this.#refold([domain])
        this.#linkNewsAt = Date.now()
      }
      return result
    }))
  }

  /** Copies of `domain` this device had no more room for until they count, and that a vote lists since: to be asked for again. */
  peerListedAgain(domain: string): string[] { return this.#entries.listedAgain(domain) }

  /** What this device's store holds of `domain` after `fromMs` and before what the session holds, for a peer that lacks it. */
  async peerEarlier(domain: string, fromMs: number): Promise<PeerEarlier | null> {
    const own = this.#startedOwn.get(domain)?.own.base
    if (own === undefined || this.#store === null || fromMs >= own.throughMs) return null
    const { entries, votes } = await this.#store.earlierRows(domain, fromMs, own.throughMs)
    const items: NegentropyItem[] = [], held = new Map<string, Uint8Array>()
    for (const { id, row } of entries) {
      if (row.entry === undefined || held.has(row.copy) || this.contentGone(domain, id) || this.contentGone(domain, row.id)) continue
      held.set(row.copy, row.entry)
      items.push({ timestamp: row.at, id: row.copy })
    }
    return { items, held, votes: new Map(votes.map(v => [v.copy, v])) }
  }

  /** Negentropy items of the domain's entries dated after `fromMs` that this session can pass on: the time it shows (0 where its author is hidden) and the copy. */
  peerItems(domain: string, fromMs = -1): NegentropyItem[] {
    const spec = this.peerDomain(domain)
    if (spec === undefined) return []
    const out: NegentropyItem[] = []
    if (domain === AUTHORITY_DOMAIN) {
      for (const [id, entry] of this.#authorityView?.entries() ?? []) out.push({ timestamp: entry.head.at!, id })
      // Also from before the state it started from, if it has them
      for (const { id, head } of this.#authorityView?.pastEntries() ?? []) out.push({ timestamp: head.at!, id })
      return out
    }
    // Those it can't open, too: a voter without the key passes on what it lists
    for (const { row, at } of this.#entries.sealed(domain)) if ((at === null || at > fromMs) && !this.contentGone(domain, row.id)) out.push({ timestamp: row.at, id: row.copy })
    const heldBack = this.#heldBackWrites(domain)
    for (const [id, entry] of this.#entries.known.get(domain) ?? []) {
      if (entry.head.at! <= fromMs || heldBack.has(id) || this.#storing.has(id) || this.contentGone(domain, id)) continue
      for (const { entry: bytes, at, copy } of this.#entries.rows(domain, id)) if (bytes !== undefined) out.push({ timestamp: at, id: copy })
    }
    return out
  }

  /** Whether this device wrote the entry that `copy` is one of. */
  isOwnEntry(domain: string, copy: string): boolean {
    return this.#entries.entry(domain, copy)?.by === this.identity.id
  }

  /** What the programs of these entries' authors made, for whoever gets them. */
  peerResults(domain: string, copies: readonly string[], budget: number, skip?: ReadonlySet<string>): ResultNode[] {
    const cas = this.#modulePrograms?.options.cas
    if (cas === undefined || budget <= 0 || domain === AUTHORITY_DOMAIN || domainLabel(this.#specOf(domain)) !== 'public') return []
    return packResults(cas, copies.flatMap(copy => this.#entries.entry(domain, copy) ?? []), budget, skip !== undefined ? { skip } : undefined)
  }

  /**
   * These copies as everybody gets them: of a private domain sealed, never in clear. `keptBack`: those of this
   * device's own writes that nobody is given now (`#heldBackWrites`). `keys`: those of who signed them.
   */
  async peerEntries(domain: string, copies: readonly string[]): Promise<{ readonly entries: readonly { readonly copy: string; readonly entry: Uint8Array }[]; readonly keys: readonly WholeKey[]; readonly keptBack: ReadonlySet<string> }> {
    this.#assertOpen()
    const asked = copies.flatMap(copy => { const entry = this.#entries.entry(domain, copy); return entry === undefined ? [] : [{ copy, id: entry.id }] }), keptBack = new Set<string>()
    if (domain !== AUTHORITY_DOMAIN) {
      const heldBack = this.#heldBackWrites(domain)
      for (const { copy, id } of asked) if (heldBack.has(id) || this.#storing.has(id)) keptBack.add(copy)
    } else for (const { copy } of asked) {
      const row = this.#entries.row(domain, copy)!, { mine } = row
      if (this.#asking.has(copy) || (mine !== undefined && mine.given !== true && (mine.refused !== undefined || (this.renewChanges !== null && this.#isLate(row))))) keptBack.add(copy)
    }
    const free = asked.filter(({ copy, id }) => !keptBack.has(copy) && !this.contentGone(domain, id)), moved = await this.#handOut(domain, free.map(({ id }) => id))
    const entries = free.flatMap(({ copy, id }) => { const entry = moved.has(id) ? undefined : this.#entries.row(domain, copy)?.entry; return entry === undefined ? [] : [{ copy, entry }] })
    for (const copy of copies) { const row = this.#entries.sealedCopy(domain, copy); if (row !== undefined && !this.contentGone(domain, row.id)) entries.push({ copy, entry: row.entry! }) }
    return { entries, keys: signerKeys(entries.map(({ entry }) => entry), this.keyOf), keptBack }
  }

  /**
   * Take entries a peer sent (the authority domain's included), each checked as from anybody. They fold
   * provisionally until the domain's signers decide them. One this device already holds is accepted as held without
   * checking it again: several neighbours pass on each new entry. `options.from` names the link they came by (`PeerFactEvent.from`):
   * they are not sent back over it. `keys` and `results`: whole keys and content that came with them. A close called meanwhile waits for it.
   */
  ingestPeerEntries(domain: string, entries: readonly Uint8Array[], options: TakeOptions = {}): Promise<PeerIngestResult> {
    return this.#whileOpen(() => this.#whileRunning(() => this.#whileTaking(domain, async () => {
      if (this.#heldForCheckpoint.has(domain)) return { accepted: [], added: [], rejected: 0, broken: 0 }
      // A link passes them on once they are checked, before they are folded here: only an application hears of them after
      const taken = await this.#takeEntries(domain, entries.map(entry => ({ entry })), 'peer', options)
      if (taken.added.length === 0) return taken
      if (domain === AUTHORITY_DOMAIN) {
        await this.#refold([AUTHORITY_DOMAIN])
        // A lockbox a link brought before the epoch it keys was on this device's authority
        await this.#openHeldPeerLockboxes()
        await this.#lookAgain()
      } else if (this.#shouldDeferPeerFold(domain, taken.added)) this.#scheduleDeferredFold(domain)
      else {
        this.#deferredFoldDomains.delete(domain)
        await this.#rebuildDomainEngine(domain, 'others')
      }
      return taken
    })))
  }

  /** Run `run`, counted as running (`#startRunning`) from this call until it settles. */
  async #whileRunning<T>(run: () => Promise<T>): Promise<T> {
    const ended = this.#startRunning()
    try {
      return await run()
    } finally {
      ended()
    }
  }

  /** By domain, how many operations are taking entries into it and have not folded them yet (the authority domain: into any). */
  readonly #taking = new Map<string, number>()

  async #whileTaking<T>(domain: string, take: () => Promise<T>): Promise<T> {
    this.#taking.set(domain, (this.#taking.get(domain) ?? 0) + 1)
    try {
      return await take()
    } finally {
      const left = this.#taking.get(domain)! - 1
      if (left === 0) this.#taking.delete(domain)
      else this.#taking.set(domain, left)
    }
  }

  /**
   * Resolves once every entry this device holds now is folded and shown, whoever brought it; those
   * that come meanwhile are not waited for. A fold that cannot go on (content nobody gives, a key or
   * a derivation missing) ends the wait too: `interruptedFolds` says what it stopped at. Free where
   * nothing is being taken or folded.
   */
  async foldsHeld(): Promise<void> {
    if (this.#closing !== null) return
    const any = this.#taking.has(AUTHORITY_DOMAIN)
    const behind = [...this.#domainSpecs.keys()].filter(d => !this.#heldForCheckpoint.has(d) &&
      (any || this.#taking.has(d) || this.#runs.has(d) || this.#domainLocks.has(d) || this.#deferredFoldDomains.has(d)))
    await Promise.all(behind.map(d => {
      this.#deferredFoldDomains.delete(d)
      return this.#rebuildDomainEngine(d, 'held')
    }))
  }

  /** The topics a copy's commands are on (null: a private domain's, or one that isn't here). */
  peerEntryTopics(domain: string, copy: string): readonly string[] | null {
    const spec = this.peerDomain(domain)
    if (spec === undefined || domain === AUTHORITY_DOMAIN || domainLabel(spec) !== 'public') return null
    const entry = this.#entries.entry(domain, copy)
    return entry === undefined ? null : commandTopics(entry)
  }

  /** Schedule a coalesced sparing background fold for a domain whose new peer entries are outside active topic interests. */
  #scheduleDeferredFold(domain: string): void {
    this.#deferredFoldDomains.add(domain)
    this.#due.in('deferred', this.interests.backgroundFoldMs, () => { void this.flushDeferredFolds().catch(() => undefined) })
  }

  /** What this device played live on `topic` that the log doesn't have yet, kept beside the log (`openLiveTopic`). */
  keepLive(topic: string, kept: LiveKept): void { if (this.#closing === null) this.#store?.putLive(topic, kept) }
  async keptLive(topic: string): Promise<LiveKept | undefined> { return this.#store?.live(topic) }

  /** Fold any peer entries deferred under focused topic affinity (immediately before queries, views, sync, or focus changes). */
  async flushDeferredFolds(domain?: string): Promise<void> {
    if (this.#closing !== null || this.#deferredFoldDomains.size === 0) return
    const targets = domain !== undefined
      ? (this.#deferredFoldDomains.has(domain) ? [domain] : [])
      : [...this.#deferredFoldDomains]
    if (targets.length === 0) return
    for (const d of targets) this.#deferredFoldDomains.delete(d)
    if (this.#deferredFoldDomains.size === 0) this.#due.drop('deferred')
    for (const d of targets) {
      if (this.#domainSpecs.has(d)) await this.#rebuildDomainEngine(d)
    }
  }

  /** Whether a peer batch in `domain` only touches non-interested topics and can wait for the sparing background fold. */
  #shouldDeferPeerFold(domain: string, added: readonly string[]): boolean {
    if (this.interests.mode !== 'focused' || domain === AUTHORITY_DOMAIN || added.length === 0) return false
    if (this.#pendingOutbox.some(item => item.domain === domain)) return false
    let sawCommand = false
    for (const copy of added) {
      const entry = this.#entries.entry(domain, copy)
      if (entry === undefined) return false
      const topics = commandTopics(entry)
      if (topics.length === 0) continue
      sawCommand = true
      if (this.interests.matchesTopics(topics)) return false
    }
    return sawCommand
  }

  /**
   * Take what other sessions over the same store wrote (a browser profile's sibling tabs): their
   * entries, group keys and settlements. Their outbox stays theirs to send while they are open; one
   * of the others sends what a closed one leaves. Returns the domains that changed, and notifies
   * change listeners about them.
   */
  syncFromStore(): Promise<readonly string[]> {
    const cas = this.#modulePrograms?.options.cas
    if (cas !== undefined) void this.#retries.look(async hash => await cas.get(hash, 'any', { cache: false }) !== null).catch(() => undefined)
    // It may bring entries of every domain, as a change of the authority does
    return this.#whileOpen(() => this.#whileTaking(AUTHORITY_DOMAIN, () => syncFromStore(this.#persistenceAccess)))
  }

  async #takeOutbox(writer: string): Promise<void> {
    const took = await this.#whileOpen(() => this.#whileTaking(AUTHORITY_DOMAIN, () => takeOutbox(this.#persistenceAccess, writer)))
    // Offline, or refused for now: the writes stay queued for the next sync
    if (took && this.#online && this.host !== null) await this.publishPending().catch(() => {})
  }

  fork(options: SessionForkOptions): Promise<SessionForkResult> {
    return this.#whileOpen(async () => (await branches()).fork(this.#branchesAccess, options))
  }

  /**
   * Fold a named fork base (`ForkBase`) from the entries this device holds, as a participant checks
   * the base a child log says it forked from. `missing`: this device does not hold exactly its tail
   * (sync, then ask again). Throws `FORK_BASE_NOT_FINAL_HERE` / `FORK_BASE_NOT_HELD` when its final
   * prefix cannot be replayed here.
   */
  async foldForkBase(base: ForkBase): Promise<{ readonly kind: 'folded'; readonly engine: DomainFoldEngine } | { readonly kind: 'missing' }> {
    if (!this.#domainSpecs.has(base.domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${base.domain}`)
    const { foldForkBase, heldForkBaseTail } = await branches(), tail = heldForkBaseTail(this.#branchesAccess, base)
    if (tail === null) return { kind: 'missing' }
    return { kind: 'folded', engine: await foldForkBase(this.#branchesAccess, base, tail) }
  }

  // These private views give each operation only the state and callbacks it needs.
  // Mutable references (such as the current service after handover) stay live across awaits.
  readonly #claimed = ((session): LogSessionDerivationsAccess['claimed'] => ({ cas: () => session.#modulePrograms?.options.cas, states: session.#states, get hostHolds() { return session.#at.holds } }))(this)

  #branchesAccessView?: LogSessionBranchesAccess

  get #branchesAccess(): LogSessionBranchesAccess {
    if (this.#branchesAccessView !== undefined) return this.#branchesAccessView
    const session = this
    return this.#branchesAccessView = {
      genesis: this.#genesis,
      readyFor: entries => this.#readyFor(entries),
      domainSpecs: this.#domainSpecs,
      syncBindings: (...args) => this.#syncBindings(...args),
      flushDeferredFolds: (...args) => this.flushDeferredFolds(...args),
      engines: this.#engines,
      domainOf: name => this.domainOf(name),
      hasTopic: name => this.hasTopic(name),
      keyOf: this.keyOf,
      wantKeys: (...args) => this.wantKeys(...args),
      modulePrograms: this.#modulePrograms,
      programFor: (...args) => this.#programFor(...args),
      carryOut: async (engine, a) => {
        if (a.relation !== 'bind' && a.relation !== 'rebind') return null
        const bound = this.#authorityView?.latest().registers.bindingsOf(a.topics)[0]
        if ((a.relation === 'rebind' && bound === undefined) || this.domainOf(a.topics[0]!) !== engine.domain) return null
        const made = await (await this.#batchCalls()).carryOut(engine, a, engine.domain, a.relation === 'bind' ? undefined : bound)
        return 'ok' in made ? made.reason : null
      },
      queryEngine: (...args) => this.#queryEngine(...args),
      captureSnapshot: () => this.captureSnapshot(),
      queryAtSnapshot: (...args) => this.queryAtSnapshot(...args),
      needAtSnapshot: (...args) => this.needAtSnapshot(...args),
      commitmentParts: engines => this.#computeCommitmentParts(engines),
      now: this.#now,
      getGroupKey: (...args) => this.getGroupKey(...args),
      identity: this.identity,
      mayWriteIn: (...args) => this.#mayWriteIn(...args),
      get authorityView() { return session.#authorityView },
      get privateContentBridge() { return session.#privateContentBridge },
      logId: this.logId,
      guestCredentialNotes: spec => this.#guestCredentialNotes(spec),
      abortable: this.#abortable,
      fold: (...args) => this.#fold(...args),
      foldRows: (...args) => this.#foldRows(...args),
      trialOf: (...args) => this.#trialOf(...args),
      ensureDerivations: (...args) => this.#ensureDerivations(...args),
      deriveOptions: this.#deriveOptions,
      get derivations() { return session.#derivations },
      fetchContentInto: (...args) => this.#fetchContentInto(...args),
      fetchForRun: (...asked) => this.#fetchForRun(...asked),
      blobOf: (...args) => this.#blobOf(...args),
      latestAnswer: fn => this.#latestAnswer(fn),
      buildsFor: (domain, names) => this.#buildsFor(domain, names),
      programs: this.#programs,
      initialBindings: this.#initialBindings,
      settledHistory: this.#settledHistory,
      baseEngine: domain => this.#baseEngine(domain),
      claimed: this.#claimed,
      triedContent: async (...asked) => (await this.#ownContent()).tried(...asked),
      startsAfter: domain => this.startsAfter(domain),
      holdEarlier: domain => this.holdEarlier(domain),
      checkpointBaseOf: domain => this.checkpointBaseOf(domain),
      finalThroughMs: domain => this.#workedOut(domain)?.finalThroughMs ?? null,
      provisionalFacts: domain => this.#shownFolds.get(domain)?.provisional ?? [],
      entriesOf: domain => this.#entries.known.get(domain) ?? new Map(),
      groupKeys: this.#groupKeys,
      get host() { return session.host },
      noteHostHolds: hashes => { for (const h of hashes) this.#at.holds.add(h) },
      familyRootIfCopy: (...args) => this.#familyRootIfCopy(...args),
    }
  }

  #derivationAccessView?: LogSessionDerivationsAccess

  get #derivationAccess(): LogSessionDerivationsAccess {
    if (this.#derivationAccessView !== undefined) return this.#derivationAccessView
    const session = this
    return this.#derivationAccessView = {
      claimFacts: this.#claimFacts,
      now: this.#now,
      withContent: work => this.#withContent(work),
      get derivationClaims() { return session.#derivationClaims },
      set derivationClaims(value) { session.#derivationClaims = value },
      get claimBacklog() { return session.#claimBacklog },
      set claimBacklog(value) { session.#claimBacklog = value },
      get authorityView() { return session.#authorityView },
      identity: this.identity,
      get derivations() { return session.#derivations },
      set derivations(value) { session.#derivations = value },
      engines: this.#engines,
      syncBindings: (...args) => this.#syncBindings(...args),
      claimed: this.#claimed,
      worthLeft: this.#worthLeft,
      abortable: this.#abortable,
      fold: (...args) => this.#fold(...args),
      trialOf: (...args) => this.#trialOf(...args),
      domainSpecs: this.#domainSpecs,
      guestCredentialNotes: spec => this.#guestCredentialNotes(spec),
      logId: this.logId,
      commitAuthored: (domain, draft) => authoring.now !== null
        ? authoring.now.commitAuthored(this.#authoringAccess, domain, draft, {})
        : authoring().then(m => m.commitAuthored(this.#authoringAccess, domain, draft, {})),
      derivationTables: this.#derivationTables,
      overturnedDomains: this.#overturnedDomains,
      foldAnew: domain => this.#foldAnew(domain),
      actOnPending: (domain, until) => this.#actOnPending(domain, until),
      pendingSteps: this.#pendingSteps,
      nextFoldMove: domain => this.#nextFoldMove(domain),
      withDomainLock: (domain, fn) => this.#withDomainLock(domain, fn),
      verifyPolicy: this.#deriveOptions?.verify,
      topicsOf: (table, domain) => this.#tableTopics(table, domain),
    }
  }

  #syncAccessView?: LogSessionSyncAccess

  get #syncAccess(): LogSessionSyncAccess {
    if (this.#syncAccessView !== undefined) return this.#syncAccessView
    const session = this
    return this.#syncAccessView = {
      ingestEntries: (domain, entries, keys = []) => this.#takeEntries(domain, entries, 'service', { keys }),
      submitEntries: (domain, items, content) => this.#submitEntries(domain, items, content === undefined ? {} : { content }),
      pullDomain: (domain, told) => this.#pullDomain(domain, undefined, told),
      publishVotes: () => this.publishVotes(),
      pullCertificates: () => this.pullCertificates(),
      publishBatches: () => this.publishBatches(),
      pushCertificates: () => this.pushCertificates(),
      sendVotes: () => this.#sendVotes(),
      logId: this.logId,
      get host() { return session.host },
      domainSpecs: this.#domainSpecs,
      get online() { return session.#online },
      pendingOutbox: this.#pendingOutbox,
      heldBackWrites: domain => this.#heldBackWrites(domain),
      mayStillMake: factId => this.#mayStillMake(factId),
      noteOffered: async (domain, id) => { (await this.#trials()).noteOffered(domain, id) },
      withVoters: (domain, id) => this.#trialsHere?.withVoters(domain, id) === true,
      handOut: (domain, factIds) => this.#handOut(domain, factIds),
      agedAt: (item, at) => this.#agedAt(item, at),
      isOrdered: (domain, factId) => this.#isOrdered(domain, factId),
      now: () => this.#now(),
      keepRefusal: (...args) => this.#keepRefusal(...args),
      entries: this.#entries,
      store: this.#store,
      getGroupKey: (...args) => this.getGroupKey(...args),
      keyOf: this.keyOf,
      sealForNow: items => authoring.now !== null
        ? authoring.now.sealForNow(this.#authoringAccess, items)
        : authoring().then(m => m.sealForNow(this.#authoringAccess, items)),
      publishDeclaredContent: (...args) => this.#publishDeclaredContent(...args),
      prepareInlineDeclaredContent: (domain, entries) => this.#prepareInlineDeclaredContent(domain, entries),
      publishResults: (domain, entries) => { this.#publishResults(domain, entries) },
      noteHostHolds: hashes => { for (const h of hashes) this.#at.holds.add(h) },
      clearHostHolds: () => { this.#at.holds.clear() },
      obtainGroupKey: (...args) => this.#obtainGroupKey(...args),
      refreshAuthority: told => this.#refreshAuthority(told),
      get outside() { return session.outside },
      get authorityView() { return session.#authorityView },
      authorityAllowsMe: (...args) => this.#authorityAllowsMe(...args),
      mayWriteIn: (...args) => this.#mayWriteIn(...args),
      get rewrappedTotal() { return session.#rewrappedTotal },
      set rewrappedTotal(value) { session.#rewrappedTotal = value },
      rebuildDomainEngine: (...args) => this.#rebuildDomainEngine(...args),
    }
  }

  #authorityAccessView?: LogSessionAuthorityAccess

  get #authorityAccess(): LogSessionAuthorityAccess {
    if (this.#authorityAccessView !== undefined) return this.#authorityAccessView
    const session = this
    return this.#authorityAccessView = {
      genesis: this.#genesis,
      ingestEntries: (domain, entries, keys = []) => this.#takeEntries(domain, entries, 'service', { keys }),
      passKeys: keys => this.passKeys(keys),
      pullDomain: (...args) => this.#pullDomain(...args),
      askNews: () => this.#askNews(),
      // One held for its checkpoint takes it after the install (`catchUpFromBoot`)
      takeBootDelta: async (domain, response, from) => { if (!this.#heldForCheckpoint.has(domain)) await this.#takeBootDelta(domain, response, from) },
      repairServiceVotes: (domain, given) => this.#entries.again(votesDomain(domain), given),
      authorNow: domain => this.#authorNow(domain),
      get serviceCursors() { return session.#at.cursors },
      get host() { return session.host },
      ensureAuthorityView: (...args) => this.#ensureAuthorityView(...args),
      beginAtHost: () => this.#beginAtHost(),
      begun: () => { this.#begun() },
      logId: this.logId,
      get authorityView() { return session.#authorityView },
      domainSpecs: this.#domainSpecs,
      settledHistory: this.#settledHistory,
      entries: this.#entries,
      checkpointBases: this.#checkpointBases,
      staleCheckpoints: this.#checkpointStale,
      holdEarlier: domain => this.holdEarlier(domain),
      withdrawnSince: domain => this.#withdrawnSince(domain),
      settledEngines: this.#settledEngines,
      rebuildDomainEngine: (...args) => this.#rebuildDomainEngine(...args),
      now: this.#now,
      identity: this.identity,
      hostNow: (...args) => this.#hostNow(...args),
      withHostClock: (...args) => this.#withHostClock(...args),
      get lastBootResponse() { return session.#at.lastBoot },
      set lastBootResponse(value) { session.#at.lastBoot = value; session.#at.startless = new Set(value?.startless) },
      takeCheckpointContent: nodes => this.takeCheckpointContent(nodes),
      standardHere: () => this.#standardHere(),
      takeStandardPrograms: hashes => this.takeStandardPrograms(hashes),
      get skewMs() { return session.#at.skewMs },
      set skewMs(value) { session.#at.skewMs = value },
      openLockbox: (...args) => this.#openLockbox(...args),
      openHeldPeerLockboxes: () => this.#openHeldPeerLockboxes(),
      readRequest: () => this.#readRequest(),
      boxesListed: boxes => { this.#boxesListed(boxes) },
      entrance: () => session.entrance(),
      seatSecrets: this.seatSecrets,
      pullAuthority: (...args) => this.#pullAuthority(...args),
      bindingsAfterCheckpoint: this.#bindingsAfterCheckpoint,
      bringing: domains => this.#bringing(domains),
      applyNewBindings: async () => { this.#onBindings?.(); await this.#applyNewBindings() },
    }
  }

  get #orderingAccess(): LogSessionOrderingAccess {
    const session = this
    return {
      logId: this.logId,
      orderingKey: this.orderingKey,
      signing: this.signing,
      gatherMs: this.#gatherMs,
      now: () => this.#now(),
      get host() { return session.host },
      get at() { return session.#at },
      store: this.#store,
      get closing() { return session.#closing },
      genesis: this.#genesis,
      get authorityView() { return session.#authorityView },
      authorityRoots: this.#authorityRoots,
      authorityFinal: () => this.#authorityFinal(),
      decisions: this.#decisions,
      domainSpecs: this.#domainSpecs,
      domainOf: name => this.domainOf(name),
      entries: this.#entries,
      voidEntries: this.#voidEntries,
      checkpointBases: this.#checkpointBases,
      contentHere: (domain, entry) => this.#contentHere(domain, entry),
      heedProposed: (domain, missing, by) => { if (this.#anybodyWrites(domain)) this.#trials().then(here => { here.heedProposed(domain, missing, by) }).catch(reportFault) },
      declaredContent: this.#declaredContent,
      get lanes() { return session.#lanes },
      laneRecord: domain => this.#laneRecord(domain),
      laneSegments: domain => this.#laneSegments(domain),
      boundSince: domain => this.#boundSince(domain),
      sameBindings: (domain, a, b) => this.#sameBindings(domain, a, b),
      laneBindings: domain => this.#laneBindings(domain),
      rulesPace: () => this.#sequencePolicy(AUTHORITY_DOMAIN) ?? this.#settlement(AUTHORITY_DOMAIN),
      rulesDueAt: () => this.#rulesDueAt(),
      orders: () => this.#allDomains(),
      pageTurns: () => this.#pageTurns(),
      writingNow: domain => this.#writingNow(domain),
      seatIn: policy => this.#seatIn(policy),
      certifiesBlind: domain => this.#certifiesBlind(domain),
      sequences: domain => this.#sequences(domain),
      askClosing: (domain, factId) => { this.askClosing(domain, factId) },
      askThrough: (domain, factId, at) => { this.#askThrough(domain, factId, at) },
      settledHistory: this.#settledHistory,
      settledEngines: this.#settledEngines,
      appStates: this.#appStates,
      appStateAt: (domain, head, format) => this.#appStateAt(domain, head, format),
      quietRoot: (domain, format) => this.#quietRoot(domain, format),
      getGroupKey: (group, epoch) => this.getGroupKey(group, epoch),
      epochNumbered: (group, number) => this.#epochNumbered(group, number),
      keyHeldSince: this.#keyHeldSince,
      signedBatches: this.#signedBatches,
      sequenceCertificates: domain => this.sequenceCertificates(domain),
      ingestCertificates: (certificates, from) => this.ingestCertificates(certificates, from),
      pullCertificates: domain => this.#pullCertificates(domain),
    }
  }

  get #trialsAccess(): LogSessionTrialsAccess {
    const session = this
    return {
      logId: this.logId,
      identity: this.identity,
      orderingKey: this.orderingKey,
      get host() { return session.host },
      get online() { return session.#online },
      now: () => this.#now(),
      hostNow: () => this.#hostNow(),
      withHostClock: call => this.#withHostClock(call),
      whileRunning: run => this.#whileRunning(run),
      get authorityView() { return session.#authorityView },
      domainSpecs: this.#domainSpecs,
      entries: this.#entries,
      trial: {
        live: domain => this.#engines.get(domain),
        begin: domain => this.#rebuildDomainEngine(domain),
        moves: domain => this.#foldMoves.get(domain)?.count ?? 0,
        rest: async domain => { await this.#runs.get(domain)?.over },
        ordered: domain => this.#laneRecord(domain) !== undefined,
        place: domain => this.#lanePositions.get(domain) ?? placeAfter(this.#checkpointBases.get(domain)),
        mostFuel: domain => this.factFuel(domain),
        fold: (domain, engine, rows, given, committed) => this.#foldRows(engine, domain, rows, { given, committed }),
        passed: (domain, row, folded) => { this.#keepFolded(domain, row, folded, this.#authorityView?.version ?? -1) },
        now: () => this.#now(),
      },
      certifies: domain => this.#certifies(domain),
      votingPolicy: domain => this.#votingPolicy(domain),
      namedBy: (domain, name) => this.#namedBy(domain, name),
      copiesOf: (domain, ids) => this.#copiesOf(domain, ids),
      waits: id => this.#pendingOutbox.some(item => item.factId === id),
      askAgain: domain => { this.#askAgain(domain) },
      rebuildDomainEngine: domain => this.#rebuildDomainEngine(domain),
      sequenceMoved: (domain, why) => { this.#sequenceMoved(domain, why) },
      ingestPeerEntries: (...args) => this.ingestPeerEntries(...args),
    }
  }

  #recoveryAccessView?: LogSessionRecoveryAccess

  get #recoveryAccess(): LogSessionRecoveryAccess {
    if (this.#recoveryAccessView !== undefined) return this.#recoveryAccessView
    const session = this
    return this.#recoveryAccessView = {
      store: this.#store,
      cas: this.#modulePrograms?.options.cas,
      get hostHolds() { return session.#at.holds },
      publishContent: roots => this.publishContent(roots),
      holdFact: id => this.holdFact(id),
      genesis: this.#genesis,
      get host() { return session.host },
      domainSpecs: this.#domainSpecs,
      entries: this.#entries,
      logId: this.logId,
      keyOf: this.keyOf,
      handOut: (...args) => this.#handOut(...args),
      unrestorable: (...args) => this.#unrestorable(...args),
      mayRestore: () => this.#mayRestore(),
      since: domain => this.#since(domain),
      reaches: (domain, since) => this.#reaches(domain, since),
      publishedBase: domain => this.#publishedBase(domain),
      startless: domain => this.#at.startless.has(domain),
      keepBundle: async (domain, bytes) => await this.#keepBundle?.(domain, bytes) ?? null,
      offerCheckpoint: async (said, state) => {
        this.#madeCheckpoints.set(said.domain, { said, state, whole: true })
        await this.#finishCheckpoints().catch((error: unknown) => { throwHostFault(error) })
      },
      owe: owed => {
        this.#at.owed = Object.keys(owed.since).length > 0 || [...owed.lacked.values()].some(names => names.size > 0) ? owed : null
        // One that lacks entries may lack that too
        if (this.#at.owed !== null && this.#interpreterThere) { this.#interpreterThere = false; this.#store?.putInterpreterThere(false) }
        if (this.#at.owed !== null && this.#builtinsThere) { this.#builtinsThere = false; this.#store?.putBuiltinsThere(false) }
      },
      owed: () => this.#at.owed,
      takeFrom: async (domain, next, entries, votes) => {
        const { stopped } = entries === null ? { stopped: false } : await this.#takeEntries(domain, entries.entries, 'service', { keys: entries.keys })
        if (votes !== null) await this.#takeVotes(domain, votes.entries, 'service', { keys: votes.keys })
        // One that stopped waits for a key, and is read from the start again
        if (stopped) return
        this.#at.cursors.set(domain, next)
        this.#at.voteCursors.set(domain, next)
        this.#store?.putServiceCursor(domain, { entries: next, votes: next, ...this.#otherHost })
        if (entries === null && votes === null) return
        if (domain !== AUTHORITY_DOMAIN) await this.#rebuildDomainEngine(domain, 'others')
        await this.#pullCertificates(domain)
      },
      reads: () => this.#outside === null,
      // Not done yet: it names no store, so the next sync compares again
      noteOnlyHere: count => this.#noteAdded({ store: '', onlyHere: count }),
      syncClock: (...args) => this.#syncClock(...args),
      withHostClock: (...args) => this.#withHostClock(...args),
      request: (action, logId, body) => this.#request(action, logId, body),
      readRequest: () => this.#readRequest(),
      identity: this.identity,
      hostNow: (...args) => this.#hostNow(...args),
      groupKeys: this.#groupKeys,
      pseudonymSeeds: this.#pseudonymSeeds,
      storeLockboxes: (...args) => this.storeLockboxes(...args),
      contentGone: (...args) => this.contentGone(...args),
    }
  }

  #familyAccessView?: LogSessionFamilyAccess

  get #familyAccess(): LogSessionFamilyAccess {
    if (this.#familyAccessView !== undefined) return this.#familyAccessView
    const session = this
    return this.#familyAccessView = {
      get host() { return session.host },
      get authority() { return session.authority },
      logId: this.logId,
      identity: this.identity,
      domainSpecs: this.#domainSpecs,
      submitAuthority: (...args) => this.submitAuthority(...args),
      authorNow: domain => this.#authorNow(domain),
      hostNow: () => this.#hostNow(),
      holdEarlier: domain => this.holdEarlier(domain),
      checkpointBases: this.#checkpointBases,
      submitEntries: (domain, items) => this.#submitEntries(domain, items),
      familyFacts: (...args) => this.familyFacts(...args),
      entries: this.#entries,
      syncWithHost: (...args) => this.syncWithHost(...args),
      keyOf: this.keyOf,
      genesis: this.#genesis,
      domainOf: name => this.domainOf(name),
      importedHere: (domain, factId) => this.#engines.get(domain)?.hasImported(factId) === true || this.#settledEngines.get(domain)?.engine.hasImported(factId) === true,
      outcomeOf: (domain, factId, part) => this.#engines.get(domain)?.ahead.getOutcome(factId, part),
      refusalOf: factId => this.refusalOf(factId),
    }
  }

  #checkpointsAccessView?: LogSessionCheckpointsAccess

  get #checkpointsAccess(): LogSessionCheckpointsAccess {
    if (this.#checkpointsAccessView !== undefined) return this.#checkpointsAccessView
    const session = this
    return this.#checkpointsAccessView = {
      genesis: this.#genesis,
      readyFor: (entries, registers) => this.#readyFor(entries, registers),
      get prunedBehind() { return session.#at.prunedBehind }, lacksContent: domain => this.lacksContent(domain), checkpointBases: this.#checkpointBases, get serviceCursors() { return session.#at.cursors }, entries: this.#entries, keyOf: this.keyOf, keys: this.keys,
      finality: domain => this.finality(domain),
      decide: domain => this.#decide(domain),
      logRows: (domain, count) => this.#logRows(domain, count),
      askFirst: (domain, ref, at, queries) => this.#askFirst(domain, ref, at, queries),
      rowsWithExports: (domain, engine, positionMs) => this.#rowsWithExports(domain, engine, positionMs),
      caughtUp: (...args) => this.#caughtUp(...args),
      hasOwnUndecided: (domain, throughMs) => this.hasOwnUndecided(domain, throughMs),
      keepRefusals: (domain, throughMs) => this.#keepRefusals(domain, throughMs),
      startVotes: (domain, throughMs) => this.#startVotes(domain, throughMs),
      startLane: (domain, base) => this.#startLane(domain, base),
      baseSince: domain => this.#baseSince(domain),
      leftBehind: (domain, head) => this.#leftBases.has(`${domain}\0${head}`),
      onSequenceLane: domain => this.onSequenceLane(domain),
      publishedBase: domain => this.#publishedBase(domain),
      setAside: (domain, throughMs) => this.#setAsideFor(domain, throughMs),
      leaveOwnBase: domain => {
        const published = this.#publishedBase(domain)
        if (published === undefined) this.#checkpointBases.delete(domain)
        else this.#checkpointBases.set(domain, published)
        this.#startedOwn.delete(domain)
        this.#ownBases.delete(domain)
        this.#foldSnapshots.delete(domain)
        this.#store?.dropFoldSnapshot(domain)
      },
      keepPastCheckpoint: base => this.#keepPastCheckpoint(base),
      forgetFolds: domain => { this.#dropFolds(domain); this.#pastReads?.forget(domain) },
      states: this.#states,
      authorityRoots: this.#authorityRoots,
      signers: () => this.#signers(),
      takeSigners: signers => { this.#shownSigners = signers },
      votesBefore: (domain, throughMs) => this.#votesBefore(domain, throughMs),
      cutBy: (domain, ms) => this.#cutBy(domain, ms),
      coverAuthority: fromMs => this.#coverAuthority([], fromMs),
      authorityPulled: () => this.#authorityPull,
      settledHistory: this.#settledHistory,
      domainSpecs: this.#domainSpecs,
      get authorityView() { return session.#authorityView },
      set authorityView(value) { session.#authorityView = value },
      startAuthority: base => { this.#startAuthority(base) },
      rebuildDomainEngine: (...args) => this.#rebuildDomainEngine(...args),
      withDomainLock: (...args) => this.#withDomainLock(...args),
      verifyForRelease: (...args) => this.#verifyForRelease(...args),
      settledEngines: this.#settledEngines,
      staleCheckpoints: this.#checkpointStale,
      logId: this.logId,
      modulePrograms: this.#modulePrograms,
      get host() { return session.host },
      store: this.#store,
    }
  }

  #authoringAccessView?: LogSessionAuthoringAccess

  get #authoringAccess(): LogSessionAuthoringAccess {
    if (this.#authoringAccessView !== undefined) return this.#authoringAccessView
    const session = this
    return this.#authoringAccessView = {
      keyOf: this.keyOf,
      domainSpecs: this.#domainSpecs,
      now: this.#now,
      wantKeys: ids => this.wantKeys(ids),
      keepKeys: ids => { for (const id of ids) this.keys.add(this.keyOf(id)!) },
      getGroupKey: (...args) => this.getGroupKey(...args),
      sealsAt: (...args) => this.#sealsAt(...args),
      get authorityView() { return session.#authorityView },
      mayWriteIn: (...args) => this.#mayWriteIn(...args),
      guestCredentialNotes: spec => this.#guestCredentialNotes(spec),
      identity: this.identity,
      logId: this.logId,
      creator: () => this.#genesis.creator,
      get service() { return session.host },
      get online() { return session.#online },
      withDomainLock: (...args) => this.#withDomainLock(...args),
      writing: (domain, at) => this.#startWriting(domain, at, this.#now() + CLOCK_NOISE_MS),
      ownWrite: (domain, factId, origin) => this.#noteOwnWrite(domain, factId, origin),
      learnKey: publicKey => { this.keys.add(publicKey) },
      claimed: this.#claimed,
      claimFacts: this.#claimFacts,
      ranAlready: (domain, entry) => ranAlready(this.#derivationAccess, domain, entry),
      rebuildDomainEngineNow: domain => this.#rebuildDomainEngineNow(domain),
      appendLive: (domain, entry) => this.#appendLive(domain, entry, entry.id),
      coverAuthority: (domain, atMs) => this.#authorityReplay === null && this.#lacksHistory(domain) !== 'fold' && atMs >= (this.#authorityView?.startsAtMs ?? Number.NEGATIVE_INFINITY) ? undefined : this.#coverAuthority([domain], atMs),
      inDomain: (...args) => this.#inDomain(...args),
      entries: this.#entries,
      actOnPending: (domain, until) => this.#actOnPending(domain, until),
      pendingSteps: this.#pendingSteps,
      interruptedFolds: this.#interrupted,
      engines: this.#engines,
      syncBindings: (...args) => this.#syncBindings(...args),
      fold: (...args) => this.#fold(...args),
      setInterruption: (...args) => this.#setInterruption(...args),
      liveFold: this.#shownFolds,
      store: this.#store,
      rebuildDomainEngine: (...args) => this.#rebuildDomainEngine(...args),
      outboxWriter: this.#writers?.id,
      pendingOutbox: this.#pendingOutbox,
      notifyChange: (...args) => this.#notifyChange(...args),
      writesUnsent: (...args) => this.#writesUnsent(...args),
      storing: this.#storing,
      notifyAuthored: (domain, factIds) => {
        // A write dated above every quiet bound needs no verifier call (no vote can list it yet)
        for (const factId of factIds) {
          const t = this.#entries.known.get(domain)?.get(factId)?.head.at
          if (t !== undefined && t !== null) this.#verifiers.noteAuthored(domain, this.#copiesOf(domain, [factId]), t)
        }
        // A write dated behind a closed window is refused at once (it never folds), as every replica will
        const decisions = this.#decide(domain)?.decisions
        if (factIds.some(id => decisions?.get(id) === 'refused')) void this.#rebuildDomainEngine(domain)
        const heldBack = this.#heldBackWrites(domain)
        if (heldBack.size > 0) this.#heldBack.set(domain, heldBack)
        const out = factIds.filter(id => !heldBack.has(id))
        if (out.length > 0) this.#emitPeerFacts({ domain, copies: this.#copiesOf(domain, out), source: 'author' })
      },
      authorNow: domain => this.#authorNow(domain),
      privacyAt: (domain, position) => this.privacyAt(domain, position),
      assertAfterGenesis: authorTimeMs => this.#assertAfterGenesis(authorTimeMs),
      assertBoundAt: (domain, topics, authorTimeMs) => this.#assertBoundAt(domain, topics, authorTimeMs),
      pseudonymFor: (...args) => this.#pseudonymFor(...args),
      modulePrograms: this.#modulePrograms,
      get hostHolds() { return session.#at.holds },
      publishContent: (...args) => this.publishContent(...args),
    }
  }

  #reconcileAccessView?: LogSessionReconcileAccess

  get #reconcileAccess(): LogSessionReconcileAccess {
    if (this.#reconcileAccessView !== undefined) return this.#reconcileAccessView
    const session = this
    return this.#reconcileAccessView = {
      get host() { return session.host },
      withHostClock: (...args) => this.#withHostClock(...args),
      logId: this.logId,
      readRequest: () => this.#readRequest(),
    }
  }

  #persistenceAccessView?: LogSessionPersistenceAccess

  get #persistenceAccess(): LogSessionPersistenceAccess {
    if (this.#persistenceAccessView !== undefined) return this.#persistenceAccessView
    const session = this
    return this.#persistenceAccessView = {
      readyFor: (entries, registers) => this.#readyFor(entries, registers),
      states: this.#states, checkpointBases: this.#checkpointBases, get serviceCursors() { return session.#at.cursors }, get voteCursors() { return session.#at.voteCursors },
      addedToRestored: added => { this.#added = added },
      interpreterThere: there => { this.#interpreterThere = there },
      builtinsThere: there => { this.#builtinsThere = there },
      get otherHost() { return session.#otherHost.host },
      readElsewhere: () => { this.#at.unmet = true },
      takeStoredVotes: async (domain, votes) => { if (votes.length > 0) await this.#entries.take(votesDomain(domain), votes, 'store') },
      peerCheckpoints: this.#peerCheckpoints,
      foldSnapshots: this.#foldSnapshots,
      ownBuilds: this.#ownBuilds,
      keepPastCheckpoint: base => this.#keepPastCheckpoint(base),
      takeStoredAuthority: async (entries, made = []) => {
        const gone = this.#entries.heedStore(AUTHORITY_DOMAIN, made, entries), { added } = await this.#takeEntries(AUTHORITY_DOMAIN, entries, 'store')
        this.#entries.forget(AUTHORITY_DOMAIN, gone)
        for (const id of gone) this.#authorityView?.forget(id)
        return added.length + gone.length
      },
      changesMade: () => this.#entries.mine(AUTHORITY_DOMAIN),
      setAside: this.#setAside,
      startFromOwn: (domain, base, record, published) => {
        this.#checkpointBases.set(domain, base)
        const own = { record, base }
        this.#startedOwn.set(domain, { own, published })
      },
      publishedBase: domain => this.#publishedBase(domain),
      ownBaseHolds: domain => this.#ownBaseHolds(domain),
      holdEarlier: domain => this.holdEarlier(domain),
      restoreOrderChanges: (...args) => { this.#restoreOrderChanges(...args) },
      restoreLanes: (...args) => this.#restoreLanes(...args), readyOrders: () => this.#readyOrders(),
      startLane: (domain, base) => this.#startLane(domain, base),
      startVotes: (domain, throughMs) => this.#startVotes(domain, throughMs),
      takeVotesMoved: () => { const moved = [...this.#votesMoved]; this.#votesMoved.clear(); return moved },
      store: this.#store,
      logId: this.logId,
      get begins() { return session.#begins },
      set begins(value) { session.#begins = value },
      startAuthority: base => { this.#startAuthority(base) },
      pseudonymSeeds: this.#pseudonymSeeds,
      groupKeys: this.#groupKeys,
      seatSecrets: this.seatSecrets,
      keys: this.keys,
      domainSpecs: this.#domainSpecs,
      entries: this.#entries,
      restoreRefusal: item => this.#restoreRefusal(item),
      noteUnsent: outbox => this.#noteUnsent(outbox),
      takeMoved: (moved, loaded) => this.#takeMoved(moved, loaded),
      restoreOwnWrite: (domain, entry, origin) => {
        if (commandTopics(entry).length > 0 && entry.by === this.identity.id) this.#noteOwnWrite(domain, entry.id, origin)
      },
      pendingOutbox: this.#pendingOutbox,
      watchWriter: writer => this.#writers?.watch(writer),
      disproved: this.#disproved,
      rebuildDomainEngine: (...args) => this.#rebuildDomainEngine(...args),
      // As an overturn here does: the kept folds took the claim now disproved
      dropFolds: domain => { this.#dropFolds(domain); this.#foldSnapshots.delete(domain) },
      setGroupKey: (...args) => this.setGroupKey(...args),
      get changeSource() { return session.#changeSource },
      set changeSource(value) { session.#changeSource = value },
      notifyChange: (...args) => this.#notifyChange(...args),
    }
  }
}

/**
 * How an entry reads as a command: one that takes another over (`takes`) as the family command it carries (its
 * author, its parts), naming the original and its importer; any other entry as itself.
 */
function commandView(entry: LogEntry): { readonly writing: LogEntry; readonly imported?: ImportedCommand } {
  const { takes } = entry
  return takes === null ? { writing: entry } : { writing: takes.entry, imported: { factId: takes.entry.id, authorTimeMs: takes.entry.head.at!, importerHex: entry.by } }
}

/** The commands of an entry as they are listed, each with what became of it. `hidden`: without what they asked for. */
function commandParts({ commands }: LogEntry, hidden: boolean, outcomeOf: (index: number) => CommandOutcomeRecord | undefined): SettledCommand['parts'] {
  return commands.map(({ topic, command, input }, index) => {
    const outcome = outcomeOf(index)
    return { topic, command, ...(hidden ? {} : { input }), ...(outcome === undefined ? {} : { outcome: outcome.status, ...(outcome.reason !== undefined ? { reason: outcome.reason } : {}), ...(outcome.lacks !== undefined ? { lacks: outcome.lacks } : {}), ...(outcome.at !== undefined ? { at: outcome.at } : {}) }) }
  })
}
