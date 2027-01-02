import { rootNamed, type WrongRoot } from './signed-root.js'
import { SET_REDUCER } from '@chronolog/kernel'
import type { AudienceQuestion } from './authority-seats.js'
import { MAX_READ_VIEW_QUERY_MANY } from './read-view-limits.js'
import { errorDetails, operationError, unknownTopic } from './operation-error.js'
import { domainLabel, domainsOf, domainWith, topicSettingsOf } from './domain-records.js'
import type { LogTopicInterestsApi, TopicAffinityOptions } from './log-topic-affinity.js'
import { observeOperation } from './operation-observer.js'
/**
 * The application session over a log service: what apps and pages call (`topic`, `query`,
 * `submit`, `command`, `onChange`, `status`, roles) on a `LogSession` that keeps the device's
 * state, folds pinned programs bound on-log, and syncs with the page's log service in the
 * background. Writes are local first: `submit` resolves once the write is durable on the device
 * and folded provisionally; `finalized()` resolves when the log service has settled it.
 */
import type { ReducerSandbox } from '@chronolog/materializer'
import type { ReducerHost } from '@chronolog/materializer/reducer-host'
import type { ProcessWorkers } from '@chronolog/materializer/process-workers'
import { resolveDefaultReducerHost } from './reducer-host-registry.js'
import type { BuiltinRuntime } from '@chronolog/materializer/builtin-runtime'
import { createBuiltinRuntime, instantiateSqliteBuiltin } from './builtin-providers.js'
import type { LogBuiltinHints } from './log-builtin-hints.js'
import type { TagRelay } from './log-session-tags.js'
import type { TagMailer } from './tag-mail.js'
import type { LogDraft, LogDrafts, LogDraftOptions, LogDraftsApi } from './log-drafts.js'
import { DEFAULT_PRESENCE_TTL_MS, LOG_CLAIMS_TOPIC, LOG_DRAFTS_TOPIC, LOG_VOTES_TOPIC } from './log-signal-constants.js'
import type { LogSignals, LogPresenceEntry, LogPresenceMember, LogSignal, LogSignalDiagnostics, LogSignalSendOptions, LogSignalSiblingsFactory } from './log-signals.js'
import type { LogSignalBody } from './log-signal-frame.js'
import type { LogPeerInfo, LogPeerLinkConnection, LogPeerMesh, LogPeersIce, LogPeersOptions } from './log-peer-mesh.js'
import { assertDeriveOptions, captureLogDeriveOptions } from './log-derive-options.js'
import { ContentAddressedStore, MemoryBytesStore, readBlobDag, writeBytesMany, type BytesStore, type BytesStoreEntry } from '@chronolog/records'
import type { CommandOutcomeRecord, WriteResult, EntryExpectation, FoldInterruption, DomainRows, LogEntry, GuestLimits, EntryRequest, Lacks, OutboxTarget } from '@chronolog/kernel'
import { SOURCE_TOPICS, isComputeRunner, type VerifierJetRegistry, commandIdOf, MAX_REQUEST_MS } from '@chronolog/kernel'
import { assertKnownOptions, bytesToHex, decodeUtf8, hexToBytes, optionKeys, perfCount, perfTimeAsync, sha256Sync, throwHostFault, utf8, isPrincipalId, principalOf, ROOT_TOPIC, type KeyHex, type Path, type PrincipalId, type Step, type StepName } from '@chronolog/canonical'
import { importSigningPrivateKey, isCircle, preloadMLDSA65, type JsonValue } from '@chronolog/protocol'
import { preloadRights } from '@chronolog/authority/rights'
import { preloadStateTree } from '@chronolog/state-tree'
import type { SourceRecord, SourceRule } from '@chronolog/state-tree/shown'
import { heardOf } from './authority-sources.js'
import { decryptEpochPayload, encryptEpochPayload, epochKeyCommitment } from '@chronolog/crypto'
import { askedRight, type AskingRight, mayBy, mayWithout, rightsBehind } from './asked-right.js'
import type { ApplicationContent, ContentGetOptions } from './content.js'
import { PREVIEW_MAX_BYTES, type LogPreview, type PreviewAttachment } from './log-previews.js'
import type { DerivationAttestation } from '@chronolog/materializer/derivation-table'
import type { ContentProgress } from './log-content-progress.js'
import { ContentBrokenError, contentRootOf, isPrivateContentReference, type BlobReference, type ContentPutInput, type ContentPutOptions } from './content-bytes.js'
import type { CasMirrorClient } from './cas-mirror.js'
import { normalizeVerifiedCasNode, type MirrorCasNode } from './cas-node-normalize.js'
import { MAX_WITHDRAW_FACTS } from './authority-relations.js'
import type { PictureGap, PictureQuestion, PictureSet } from './picture.js'
import type { SqlJoinCache, SqlJoinCacheStats, SqlJoinResult, SqlJoinSources } from './sql-join.js'
import { hasPendingOutbox } from './outbox-pending.js'
import { encodePicture, PICTURE_MEDIA_TYPE, signedPicture } from './published-picture.js'
import type { DeviceActsDesk } from './device-acts.js'
import type { PrivateStep, PrivateStepMade } from './private-steps.js'
import { takenOver, type ConfirmNeeds, type TakenOver } from './device-confirm.js'
import { askedFor, letIn, signersWaiting, type SignersAnswer, type SignersDesk, type SignersWaiting, type WhoSigns, type OwnersKey } from './signer-steps.js'
import type { Approver } from './log-approver.js'
import type { ApprovalObject } from './approval.js'
import { releaseDigest } from './named-bytes.js'
import { personOf, workerOf, worksForPersonOf } from './authority-members.js'
import { entersNamed, factsNamedIn, AUTHORITY_DOMAIN, approverKey, MAX_PROPOSAL_TTL_MS, trusting, voterName, PROPOSAL_TTL_MS, DEFAULT_HISTORY_RETENTION, historyRetentionOf, epochReaderExpired, guestLimitsOf, guestMaySignal, opensWrites, type HistoryRetention, admitAs, admitKeyringAs, deviceSubjectOf, pageOpensTo, pageRoleOf, displayNameKey, validDisplayName, recoveryShareCount, groupAdmits, oldestFirst, proposalIdOf, type GrantRegister, type GroupMemberRegister, type ProposalRegister, type BranchPolicy, type AuthorityAssertion, type InviteRegister, type JoinAttestation, type JoinRequest, type ReleaseFile, type ReleaseRegister, cameInThrough, capable, type KeyringOwner, type RemovedKeyring, type ReturnRegister, type GroupEpochRegister, memberIndex, type WorksFor, DEFAULT_GUEST_LIMITS, type RemovedKey } from './datalog-authority.js'
import { approvalByProposal, type ApprovalByProposal } from './approval-by-proposal.js'
import { authorityGenesisOf, domainRecordOf, isOpen } from './log-session-genesis.js'
import { circleId, inCircle, isSealedCell, type LogCircle, type SealedCell } from './circles.js'
import type { ShownBinding } from './shown-binding.js'
import { openCell, sealCell } from './sealed-cell.js'
import { readClaimAsk } from './claims-needed.js'
import { commandsOf, commandTopics } from './log-session-derivations.js'
import { agreesOf, ANYONE, decidingOf, ENTERS, fewest, PAGE, rowIdOf, tally, voiceShard, type Held, type Place, type RowId, type Rule, type RuleRow, type Says, type RoleDefinition, type SignerChange, accountSubject, fromOf, standsAlone } from '@chronolog/authority'
import { fallbackOf, rulesOnTheWay } from './authority-acts.js'
import { approvedFirst, onlyHere, rulesAsked, ruleStatement, ruleWarnings, shortestWaitMs, type RuleParams, type WhoDecides } from './log-session-rules.js'
import { decisionTopic, outcomePath } from './votes-binding.js'
import type { AskedFirst } from './session-approvals.js'
import type { LogSqlBranch } from './log-sql-branch.js'
import {
  commandOfUpdate,
  mapBranchOutcomes,
  type LogBranch,
  type LogBranchOptions,
  type LogBranchOutcome,
  type PersistedBranchSummary,
} from './log-branch.js'
import type { RecoveryNumber, RecoveryNumbers } from './log-recovery.js'
import type { RecoveryGuardianSpec } from './recovery-shares.js'
import type { LogJoin } from './log-entrance.js'
import type { LogStanding } from './authority-standing.js'
import type { SharedBranchParent } from './shared-branch.js'
import type { EffectSink, LogEffectDeliveryPass } from './effect-delivery.js'
import {
  ENTRY_OFFER_SIGNAL,
  type EntryOffer,
  LOG_CHANGED_SIGNAL,
  NOTICE_MAX_ENTRIES,
  lockboxTag,
  NOTICE_TAG_HEX,
  LogSession,
  type SetReducerParams,
  type FactAttestation,
  familyRootOf,
  createPseudonym,
  generateEpochKey,
  groupEpoch,
  sealGroupLockbox,
  type DomainLogGenesis,
  type RelayedSignal,
  type LogChangeSource,
  type GroupLockbox,
  type LogPrincipalIdentity,
  type LogServiceApi,
  type AuthorityFactResult,
  type SubmitAuthorityOptions,
  type SettledCommand,
  type FoldedCommand,
  type BootCheckpoint,
  type BootResponse,
  type LogHistoryExport,
  type LogHistoryRequest,
  type LogSessionOptions,
  decodeCheckpointBundle,
  encodeCheckpointBundle,
  checkpointPartsOf,
  type RuleAsks,
  withApproval,
} from './log-session.js'
import type { IdleHandle } from './idle-prefetch.js'
import type { ShowRow, ShowRowsOptions, SignedState } from './show-rows.js'
import type { RemovalStands } from './early-word.js'
import type { GivenEntry, DomainFinality, DomainReadEvidence, FactStatus, LogMoment, LogMomentCost, LogMomentTarget, LogCheckpoint, LogSessionSnapshot, StateSnapshot, OwnChange, ShownWithKeys, StartingEpochKey, TopicOptions } from './log-session-types.js'
import type { HostChoice, LogHostsOptions } from './log-host-choice.js'
import type { LogHost } from './log-hosts.js'
import type { HostState } from './log-host-list.js'
import type { CopySize } from './log-service-runtime.js'
import { backoffMs } from './backoff.js'
import { DueWork } from './due-work.js'
import type { FollowedLine } from './release-lines.js'
import { unpackCertificate } from './settled-sequence.js'
import type { AuthorityAt } from './log-authority-view.js'
import type { GivenUp } from './contact-clock.js'
import { DEFAULT_REBASE_ON, OwnWrites, type LogRefusal, type OwnWriteRecord, type OwnWriteState } from './log-own-writes.js'
import { encodeLogWire, decodeLogWire } from './log-wire.js'

/** What `LogApplicationSession.openSealed` found. */
export type OpenedCell = { readonly ok: true; readonly value: JsonValue } | { readonly ok: false; readonly reason: 'no-key' | 'damaged' }

/** A binding that follows a release line of another log, as this device knows it (docs/SHOWN.md §3). */
export interface FollowedRelease {
  readonly topics: readonly string[]
  readonly domain: string
  readonly line: FollowedLine
  /** Why the line took back what runs here. It goes on running until the line has another one, or an administrator binds one. */
  readonly withdrawn: string | null
  /** Why the release put in last couldn't take over the state here: the program before it runs on, with the state as it was. */
  readonly refused: string | null
  /** A release that is out and needs what only an administrator gives, as far as this device has both logs open. */
  readonly waits: { readonly seq: number; readonly needs: readonly string[] } | null
}
/** What this log says of another one it goes by (`setSource`). */
export interface LogSourceRule extends Partial<Pick<SourceRule, 'age' | 'old' | 'need' | 'who' | 'stronger' | 'from'>> {
  readonly logId: string
  /** The domain there whose state counts. Left out: its people. */
  readonly domain?: string
  /** The topics of that domain that count. Left out: all of them. */
  readonly topics?: readonly string[]
  /** What came of its entries counts, too. */
  readonly outcomes?: boolean
}
/** A log this one goes by for people's rights. */
export interface LogSource {
  readonly name: string
  readonly logId: string
  /** As of when this log knows who has what there: a list of people says it, so that everybody sees if news has stopped coming. Null: nothing was shown yet. */
  readonly heardMs: number | null
  /** How long that lasts, in ms (docs/SHOWN.md §1). Null: until there is news. */
  readonly age: number | null
  /** Why it counts for nothing any more. */
  readonly ended: SourceRecord['ended']
}

/** Somebody by their seat in a log this one goes by: what this one calls that log, and the seat's number there. */
export type SeatOfPerson = readonly [source: string, seat: number]

export interface LogMember {
  readonly principalHex: PrincipalId
  /** The page role whose every capability it holds there (`pageRoleOf`), for display; null: none fits. */
  readonly role: string | null
  readonly accountId?: string
  /** A keyring's scope (`enrollKeyring`): what it is kept for. A keyring has no `accountId`. */
  readonly keyringScope?: string
  /** Whom it works for, where it is a key with a limit or a job's (`admitLimited`, `jobs`). A key with a limit has no `accountId`. */
  readonly worksFor?: WorksFor
  /** Whose a keyring is, from which device and when; without `accountId` it is nobody's (`KeyringOwner`). */
  readonly keyringOwner?: KeyringOwner
  /** Its account rests on the sign-in service's word alone: nobody approved it. */
  readonly attested?: true
  /** The keyring it came in through, and when its person came back with it (`ReturnRegister`). */
  readonly returned?: ReturnRegister
  /** The seats in other logs by which it is here (docs/SHOWN.md §1). */
  readonly seats?: readonly SeatOfPerson[]
  /** The same person's lost device whose place it took by a word of their passkey or recovery code: somebody replaced a device, and nobody new came. */
  readonly replaces?: string
  /** Its account is an agent's. */
  readonly agent?: true
  /** Its words on the page, sorted. At one topic it may have others (`LogApplicationSession.rights`). */
  readonly capabilities: readonly string[]
  /** Whether its wrap key is on-log, so members can seal group keys to it. */
  readonly wrapKey: boolean
  /** The name it gave itself (`setDisplayName`), its account's when it has one. */
  readonly displayName?: string
}

/**
 * What `enrollKeyring` did. `created`: this call admitted the keyring. `repaired`: the keyring was
 * already a member and this call stored what the host lacked (its wrap key, or a lockbox of an epoch
 * this device holds). Both false: everything was in place, and the call changed nothing.
 */
export interface KeyringEnrollment {
  readonly created: boolean
  readonly repaired: boolean
  /**
   * Whether a service has it with every key. False: none could be reached, and this device or another one gives it there when one can.
   * Until then the keyring opens nothing on a new device (`ownChanges` names it).
   */
  readonly sent: boolean
  /**
   * The account whose recovery it is (`KeyringOwner`), or null: nobody's, since the page never approved
   * this device for an account. Then it holds keys, and gives nobody back their vote.
   */
  readonly accountId: string | null
}

/** An open proposal, with how many say yes to it in each of its ballots. */
export interface LogProposal extends Omit<ProposalRegister, 'ballots'> {
  readonly proposalId: string
  /** One for each rule that asks. `yes`: how many of its people say so, 0 where the voices stand in a domain of their own (`vote`). */
  readonly ballots: readonly (ProposalRegister['ballots'][number] & { readonly yes: number })[]
}

/** What came of a proposal, or of a word on one. */
export interface LogProposalResult {
  readonly proposalId: string
  /** Whether it is no longer pending: carried out, or refused by a vote that is over. */
  readonly applied: boolean
  /** It has passed and waits: anybody's device can carry it out from then on. */
  readonly dueMs?: number
}

/** What came of a rule that an app wrote (`LogApplicationSession.rule`). */
export interface LogRuled {
  /** What `endRule` and `instead` take. */
  readonly id: RowId
  /** Null: it is in force. Else whoever decides there is asked, and then it is. */
  readonly proposal: LogProposalResult | null
  /** What can't be taken back any more (`ruleWarnings`, which tells it beforehand). */
  readonly warnings: readonly string[]
}

/** How something is done that may take the agreement of others (`LogApplicationSession.decided`). */
export interface DecidedOptions {
  /** Who signs along with it where a rule is met `together`: an approval window. A function is asked for one only then. */
  readonly approved?: Approver | (() => Approver)
  /** Of a proposal: when it lapses. */
  readonly expiresAtMs?: number
  /** Of a proposal: whose rules shall decide, if several could. */
  readonly at?: Place
}

/** What goes with a proposal (`LogApplicationSession.propose`). */
export interface ProposeOptions extends Omit<DecidedOptions, 'approved'> {
  readonly fallback?: true
  readonly approved?: Approver
}

/**
 * The error of a change that takes the agreement of others where it is made (docs/POWERS.md §5). `propose(error.assertions)` asks them for the same change, and with
 * `together` it is enough that they sign it with its author, as in an approval window. `decided` does either.
 */
export interface RuleAsksError extends Error {
  readonly code: 'AUTHORITY_RULE_ASKS'
  /** The rules that it doesn't meet. */
  readonly rules: readonly RowId[]
  readonly together?: true
  readonly assertions: readonly AuthorityAssertion[]
}

/** Whether `err` is a change that rules ask the agreement of others for (`RuleAsksError`). */
export function asksRules(err: unknown): err is RuleAsksError {
  return err instanceof Error && (err as { code?: unknown }).code === 'AUTHORITY_RULE_ASKS'
}

/** The log's recovery guardians as `LogApplicationSession.guardians` shows them (no sealed shares). */
export interface LogGuardians {
  readonly threshold: number
  /** The recovery keyring (a reader member holding the keys a recovered device adopts). */
  readonly keyringHex: string
  readonly delayMs: number
  /** The account a recovered device joins (the setter's): it holds what the account holds. */
  readonly accountId?: string
  /** The key-only setter whose grants a recovered device takes (no account). */
  readonly principalHex?: string
  readonly setAtMs: number
  readonly guardians: readonly { readonly principalHex: string; readonly shareIndex: number; readonly label?: string }[]
}

/** Who sets guardians, and how (`LogApplicationSession.setGuardians`). */
export interface LogGuardiansSetup {
  /** Each guardian's ML-DSA-65 key and ML-KEM-768 public key; guardians need not be members. */
  readonly guardians: readonly RecoveryGuardianSpec[]
  /** How many guardians must answer (1..guardians). */
  readonly threshold: number
  /** How long guardians wait after a request before answering (default `DEFAULT_RECOVERY_DELAY_MS`). */
  readonly delayMs?: number
  /** Where others have to agree: when the proposal lapses. */
  readonly expiresAtMs?: number
}

/** A pending recovery request, as live devices and guardians see it. */
export interface LogRecoveryRequest {
  readonly principalHex: string
  readonly label?: string
  readonly requestedAtMs: number
  /** Authority time from which guardians may answer it. */
  readonly readyAtMs: number
  /** Listed guardians that answered, of `threshold`. */
  readonly shares: number
  readonly threshold: number
}

/** The default wait between a recovery request and the guardians' answers: a day for the account's devices to cancel it. */
export const DEFAULT_RECOVERY_DELAY_MS = 24 * 60 * 60 * 1000

/** An invitation as an admitter made it: share `token` (its secret) with whoever should join. */
export interface LogInvitation {
  readonly inviteId: string
  /** The invite's secret seed, hex: anyone holding it can join, until its uses run out or it expires. */
  readonly token: string
  readonly role: string
  readonly maxUses: number
  readonly expiresAtMs: number
  /**
   * Where the log is kept besides the host in use, one address at most. Whoever gets the invitation opens the log with them
   * (`hosts: { also }`), and so gets in where the first host fails. None for a log with one host.
   */
  readonly also?: readonly string[]
}

/** One write of a submission: a topic and its reducer input (the reducer's `tx.payload`). */
export interface LogTopicUpdate {
  readonly topic: string
  readonly input: unknown
  /** The command name the fact carries (`tx.intent`); defaults to `update`. */
  readonly command?: string
}

/** Whoever hears later that somebody waits for claims needn't act on it. */
const CLAIMS_ASKED_TTL_MS = 10_000
/** For so long the ICE configuration asked for ahead of the first dial serves it: a credential in it can be short-lived. */
const ICE_AHEAD_MS = 30_000

/** Simulations whose time `submit` still knows. */
const SIMULATIONS_KEPT = 64

/** The names a caller may give its writes (`LogSubmission.operationId`). */
const OPERATION_ID = /^[A-Za-z0-9][A-Za-z0-9_.:#-]{0,127}$/u

/** What a submission would do (a local branch's `simulate`). */
export interface LogSimulation {
  readonly outcomes: readonly LogBranchOutcome[]
  /** The states after it of the topics that the caller named (`states`), and of no others. */
  readonly states: Readonly<Record<string, unknown>>
  /** The author time it ran under: the caller's, or one chosen for it. */
  readonly authorTimeMs?: number
}

export interface ReadViewOptions {
  /** What the view is for: it waits for these, where a device that is new here is still getting them. */
  readonly topics?: readonly string[]
}

/** What a preview, or a write on a branch, is to answer besides its outcomes. */
export interface NamedStates {
  /** Topics whose states after it the answer brings. Without it there are none: ask for what you need with `query`. */
  readonly states?: readonly string[]
}

/** What `LogApplicationSession.simulate` found. `submit({ ...asked, operationId: trial.operationId })` makes it. */
export interface LogTrial extends LogSimulation {
  /** The caller's, or one chosen for it. */
  readonly operationId: string
  readonly authorTimeMs: number
  /** Whether it changed nothing. Then there is nothing to submit: `submit` with this operation id is a write all the same. */
  readonly onlyRead: boolean
}

/** What a submission answered that changed nothing (`LogAsking`): nobody was sent anything. Each command's answer is its outcome's `result`. */
export interface LogAnswer extends Omit<LogTrial, 'states' | 'onlyRead'> {
  readonly stored: false
}

/**
 * High-level verified reference to a row in a sibling domain or external log (`LogSubmission.refs`,
 * docs/CROSS_DOMAIN.md §2.1). Automatically builds a compact `shown` witness against the source
 * domain's latest signed root.
 */
export interface LogRef {
  /** Source domain name (sibling domain in this log unless `log` is supplied). */
  readonly domain: string
  /** Optional external log session when referencing another log instead of a sibling domain. */
  readonly log?: LogApplicationSession
  /** Optional named source when referencing an external log (`ShowRowsOptions.as`). */
  readonly as?: string
  /** Path in the source domain (e.g. `['topic', 'payments', id]` or `['export', 'invoices', 'byId', id]`). */
  readonly path: Path
  /**
   * Optional child field names to auto-expand under `path`, sharing one Merkle witness.
   * Pass `'*'` to automatically expand all scalar leaf fields of an object at `path` (bounded by `MAX_SHOWN_ROWS`).
   */
  readonly fields?: readonly string[] | '*'
  /** Consume-once taker path in the reading domain (e.g. `['topic', 'orders']`). */
  readonly once?: Path | null
  /** Allow showing neighbour keys for absence proofs in private domains. */
  readonly neighbours?: boolean
  /** Optional zero-knowledge Plonky3 BLAKE3 STARK proof anchored at `path` (`docs/CROSS_DOMAIN.md §4`). */
  readonly zk?: {
    readonly statement: Uint8Array
    readonly stark: Uint8Array
    readonly verifier?: string
  }
}

export interface ShowZkInput {
  /** Anchor path in the source domain whose container holds the proved list or map (e.g. `['export', 'seats', 'rows']` or `['out', receiverKey]`). */
  readonly anchorPath: Path
  /** 171-byte encoded Plonky3 statement (`encodeSeatStatement`, `encodeMessageStatement`, `encodeTotalStatement`, `encodeMapMessageStatement`, `encodeBalanceStatement`). */
  readonly statement: Uint8Array
  /** Plonky3 BLAKE3 STARK proof bytes. */
  readonly stark: Uint8Array
  /** Proof registry verifier name (defaults to `'zk-shown'`). */
  readonly verifier?: string
  /** Optional consume-once taker path in the reading domain (e.g. `['topic', 'ballots']`). */
  readonly taker?: Path | null
}

/** High-level input for `app.proveBalanceRef()` (`Shape::Balance`, `kind=5`). */
export interface ProveBalanceRefInput {
  /** Source domain containing the private `layout: 'balance16'` / 16-byte balance map. */
  readonly domain: string
  /** Path to the balance map (e.g. `['export', 'balances', 'byAccount']`). */
  readonly path: Path
  /** Hidden account/key inside `path` whose balance is proved `>= least`. */
  readonly key: Step
  /** Minimum threshold proved in zero knowledge (`> 0`). */
  readonly least: bigint | number
  /** 32-byte purpose digest or UTF-8 purpose string (hashed with BLAKE3). */
  readonly purpose: string | Uint8Array
  /** Optional padded map depth `1..=55` (defaults to `Math.max(8, realDepth)`). */
  readonly paddedDepth?: number
  /** Optional external log session when proving from another log. */
  readonly log?: LogApplicationSession
  /** Optional named source when proving from another log. */
  readonly as?: string
  /** Proof registry verifier name (defaults to `'zk-shown'`). */
  readonly verifier?: string
}

/** High-level input for `app.proveOutboxRef()` (`Shape::MapMessage`, `kind=4`, dual-blind nullifier). */
export interface ProveOutboxRefInput {
  /** Private source domain that emitted the outbox row. */
  readonly domain: string
  /** Receiver key string (`self:<domain>/<topic>`) or structured `OutboxTarget`. */
  readonly receiver: string | OutboxTarget
  /** Outbox row ID (`effectId` hex) to claim in zero knowledge. */
  readonly rowId: string
  /** Receiving topic name (normalized to `['topic', name]`) or full taker `Path`. */
  readonly taker: string | Path
  /** Minimum `amount` predicate (defaults to `0n`). */
  readonly leastAmount?: bigint | number
  /** Validity timestamp in whole minutes (defaults to `Math.floor(Date.now() / 60_000)`). */
  readonly validAtMinute?: number
  /** Expected `kind` predicate (defaults to `0`). */
  readonly kind?: number
  /** Expected `to` receiver number predicate (defaults to `0`). */
  readonly to?: number
  /** 32-byte purpose digest or UTF-8 purpose string (hashed with BLAKE3). */
  readonly purpose: string | Uint8Array
  /** Optional padded map depth `1..=52` (defaults to `Math.max(8, outRealDepth)`). */
  readonly paddedDepth?: number
  /** Optional external log session when proving from another log. */
  readonly log?: LogApplicationSession
  /** Optional named source when proving from another log. */
  readonly as?: string
  /** Proof registry verifier name (defaults to `'zk-shown'`). */
  readonly verifier?: string
}

export interface LogSubmission {
  readonly updates: readonly LogTopicUpdate[]
  /**
   * The caller's stable id for this write (letters, digits and `_.:#-`, at most 128): submitting the same id again (after a
   * reload, a lost reply) returns the write already made instead of making another. It is signed
   * into the write as its request's id, so programs see it as `tx.operationId` and a retry signed
   * elsewhere (another device of the author) is the same request to them.
   *
   * With the id of a simulation of the same updates (`LogTrial.operationId`) it makes that one: its programs see the clock they saw then (`tx.clockMs`) where their
   * bindings allow one that old (`config.clockBehindMs`), so nothing runs again unless what it read has changed. It is dated when it goes out. Any number of
   * simulations may wait at once.
   */
  readonly operationId?: string
  /**
   * What may happen only once however often you ask for it, on whichever of your devices: `{ name: 'fee-2026-12', ends: null }`. The log counts the first
   * one that its program accepts and refuses each later one (`operation:counted:<entry>`). `ends` is a time in ms, at most 32 days ahead, and `null` for good;
   * with another end it is another request. It goes by the person: two people who ask for the same name get one each. It makes the write's operation id
   * (`LogOperation.operationId`), so there is no `operationId` beside it. One that was refused for good may be submitted again.
   */
  readonly once?: { readonly name: string; readonly ends: number | null }
  readonly authorTimeMs?: number
  /**
   * `family`: the write is valid in every log of this log's fork family (docs/FORKS.md), so copies
   * that follow this log, or this log's parent merging from it, can admit it with its signature.
   * Only on public domains. Defaults to this log alone.
   */
  readonly target?: 'log' | 'family'
  /**
   * Optimistic concurrency: the topics' last writes this write was made from (each a topic of the
   * write's domain), each by its entry's id as a read view's `topicLastOpId` gave it (`null`: no write
   * changed the topic yet). Signed into the write; wherever it folds, a topic that moved since refuses
   * the whole write (`ASSUMPTION_FAILED:<topic>`), so it never applies over a change its author
   * did not see.
   */
  readonly expects?: readonly EntryExpectation[]
  /**
   * Content ids (64-hex) the write declares beyond the content references its updates carry
   * (`LogEntry.content`): what its programs may read, which the service holds before it settles
   * the write. A write to a private domain declares its private content references itself; name
   * here a `cas:` reference it should read. What this device stored as private goes to the readers of
   * the domain as sealed copies, with all that it links; a public domain refuses it at once.
   */
  readonly content?: readonly string[]
  /**
   * Rows of other logs that the write shows, with whose word they are (docs/SHOWN.md), and the whole keys behind those words. They are checked wherever
   * the write folds, before its commands run, and a program gets them as `tx.shown`.
   */
  readonly shown?: ShownWithKeys
  /**
   * Ergonomic sibling-domain or cross-log references (`docs/CROSS_DOMAIN.md §2.1`). Each ref is
   * resolved against the source domain's latest signed root (using compact `['self', domain]` for
   * sibling domains) and merged into `shown` before signing.
   */
  readonly refs?: readonly LogRef[]
  /**
   * The person was shown these updates and agreed to them (`LogEntry.approved`). A program that asks for it (a ledger, for whatever
   * spends) refuses a write without it: `ENTRY_NEEDS_APPROVAL:<topic>`. Only the app that holds the session can say so, after asking
   * the person itself: from a client of `serveLogApplication` it is refused. An `Approver` is somebody else who is asked and signs the
   * write, where the log guards what it changes (docs/APPROVALS.md): it goes to this log alone, and is not signed again by itself.
   */
  readonly approved?: boolean | Approver
  /**
   * Abort this write as long as nobody has it: before it is stored, which takes a moment, or the head start of one that perhaps only reads (`LogAsking`), whose
   * programs it stops. After that they run wherever it arrives, and nobody takes it back. What may take long and should be stopped then is a process
   * (docs/WASI_PROCESSES.md): it is asked to end by another write. Never part of the fact.
   */
  readonly signal?: AbortSignal
  /**
   * A small picture of what the author saw when writing (a window's thumbnail), at most
   * `PREVIEW_MAX_BYTES`, on a topic the write updates (the first by default; public domains only).
   * Stored as public content and signed into the write by reference: readers fetch it only when they
   * show it (`app.previews`). It is never state.
   */
  readonly preview?: { readonly bytes: Uint8Array; readonly mediaType: string; readonly topic?: string }
  /**
   * What happens when the write, accepted in this device's fold, is refused later (an
   * earlier-authored write arrived and moved a topic it assumed, its signers or the service refused
   * it). `report` (the default): the refusal is recorded on the device (`refusals()`, `onRefusal`)
   * until the app acknowledges it. `rebase`: when the code is one of `rebaseOn`, the session signs
   * the same updates again on the current state, as the same request, which the log counts once (for 32 days, or as `once` says), each
   * assumed topic assumed at its last write then; at most `MAX_REBASES` times, then reported. Only
   * for a write whose effect is right on any state its assumptions allow (append-only input). A
   * write refused at once in the fold is never rebased (the app saw that refusal), only reported.
   */
  readonly onLateRefusal?: 'report' | 'rebase'
  /** Rejection codes `rebase` signs again on (each equal to the code, or `<code>:<detail>`). Default `['ASSUMPTION_FAILED']`. */
  readonly rebaseOn?: readonly string[]
}

/**
 * A submission that perhaps changes nothing. Its programs begin at once, and if they end in a moment (`HEAD_START_MS`) and only read, `submit` gives their answer and
 * nobody is sent anything. Otherwise it goes out as every write does, while the same run goes on. It only read if each command was accepted, returned `keep: true`
 * (with what it answers as `result`) and sent nothing to another topic.
 */
export interface LogAsking extends LogSubmission {
  readonly mayOnlyRead: true
}

/** A state of the application: `digest` changes whenever any topic state does. */
export interface LogRevision {
  readonly digest: string
  /** Canonical SHA-256 state root across all active domains at this revision. */
  readonly stateRoot?: string
  /**
   * A digest of every domain's read evidence at this revision (`LogReadView.evidenceForDomain`):
   * it changes when a fact turns final or is refused, or a cut moves, even when no state does.
   */
  readonly evidence: string
}

/** A revision's `evidence`: a digest of each domain's read evidence, in domain order. */
export function readEvidenceDigest(evidence: Iterable<DomainReadEvidence>): string {
  return bytesToHex(sha256Sync(utf8(JSON.stringify([...evidence])))).slice(0, 32)
}

export interface LogMaterialized {
  readonly opId: string
  readonly revision: LogRevision
  readonly outcome: 'accepted' | 'rejected'
  readonly rejectionCode: string | null
  /** The right that was missing, where that is why (`AUTHORITY_ASK`). */
  readonly lacks?: Lacks
  /** The topic whose program refused it, if that is one below the topic it was written to. */
  readonly rejectedAt?: string
  /** What whoever refused it says beside the code, such as the content that is missing and where was looked for it. */
  readonly rejectionReason?: string
}

/** Where one write stands. */
export interface LogOperationInspection {
  readonly applicationId: string
  /** This device, by the id of its key. */
  readonly author: string
  readonly authorTimestampMs: string | null
  readonly opId: string
  readonly operationId: string
  readonly visibility: 'public' | 'encrypted'
  readonly stored: boolean
  /**
   * What its outcome here waits for: a key, content, a step's claim or a runtime that recovers (`interruptedFolds`); past the limit for guests, the next
   * window (`againMs`), and then a new sign-in where the one it was written with is over (`writeAsGuest`); or, where its author's right to write here has
   * ended by the clock, that somebody gives them a new one (`right-ended`). One that came too late waits until those who vote have said whether a later write of
   * this device to the same topic counts (`voters`). It is written again by itself then with the
   * same operation id, also after the page was closed; `withdraw` takes it back. Null for one that is folded, or is in a moment.
   */
  readonly pending: FoldInterruption | NonNullable<ReturnType<LogSession['waitsFor']>> | null
  /** Its outcome as folded here (provisional until finalized), or the refusal, also of one that was accepted here first. */
  readonly materialized: LogMaterialized | null
  /** Inside its domain's final cut and folded in the final prefix, or refused for good. */
  readonly finalized: boolean
  /** Its effect stays: it is final, or its domain settles each topic by itself and nothing it rests on is open (`LogSession.lasts`). Show it as done from here on. */
  readonly lasts: boolean
  /** `accepted`: its signers accepted it but the cut has not passed it yet; `refused`: refused by the service or as late. */
  readonly status: 'provisional' | 'accepted' | 'final' | 'refused'
  readonly excluded: boolean
  /**
   * The facts this write was signed as before, oldest first, each refused for good with its code
   * (`late`: its window had closed; the session wrote it again in the open one, as `opId`).
   * Empty for a write never written again.
   */
  readonly revisions: readonly RefusedRevision[]
}

/** A fact that a write was signed as before, and why it was refused. */
export interface RefusedRevision { readonly factId: string; readonly code: string; readonly lacks?: Lacks }

/** A submitted write: durable here, folded provisionally, final once its domain's signers decide it (docs/FINALITY.md). */
export interface LogOperation {
  readonly id: string
  readonly operationId: string
  /**
   * What the programs see as `tx.opId`, one for each command in order: so the app knows by which name a record was made. It stays
   * when the write is signed again, and `operations.get` finds the write by it.
   */
  readonly commandIds: readonly string[]
  readonly stored: true
  inspect(): Promise<LogOperationInspection>
  /** Its outcome as folded here, once folded, or `rejected` with `withdrawn` (never waits for finality; the final outcome can differ). */
  materialized(options?: { readonly signal?: AbortSignal }): Promise<LogMaterialized>
  /** The outcome once it is final (or `rejected`: with `late` or the service's code if refused, with `withdrawn` once its withdrawal is final). */
  finalized(options?: { readonly signal?: AbortSignal }): Promise<LogMaterialized>
}

/** A change of the application's state. */
export interface LogChange {
  readonly kind: 'materialized'
  readonly changedTopics: readonly string[]
  /** `store`: taken from the device store another session (a sibling tab) wrote. */
  readonly source: LogChangeSource
  /** The revision the change made; computed (a hash of the state) when first read, so read it in the listener. */
  readonly revision: LogRevision
}

/** One entry of a batched read-view query (`LogReadView.queryMany`). */
export interface LogReadViewQuery {
  readonly topic: string
  readonly input?: unknown
}

/** One outcome of a batched read-view query (`LogReadView.queryMany`). */
export type LogReadViewQueryResult<T = unknown> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly code: string; readonly message: string; /** The right that the program found missing (`ctx.need`). */ readonly lacks?: Lacks }

export { MAX_READ_VIEW_QUERY_MANY }

/** One coherent read of the application at a revision. */
/** Where a topic's answers come from in one captured state (`LogReadView.topicSource`). */
export interface ReadTopicSource {
  readonly domain: string
  /** The domain's state root. */
  readonly root: string
  /** Everything final up to this time of the log is in that state (`null`: nothing is final yet). */
  readonly throughMs: number | null
  /** The program that answers, by its binding's hash. `null`: none this device can run. */
  readonly program: string | null
  /** The topic's own state root: changes with any change of its state, one from a late write included. */
  readonly stateRoot: string | null
  /** The fact id of its last accepted write. */
  readonly lastOpId: string | null
}

export interface LogReadView {
  readonly applicationId: string
  readonly revision: LogRevision
  /** Canonical SHA-256 state root of this captured immutable snapshot. */
  readonly stateRoot: string
  /** Authority cut commitment at this snapshot (`null` when no authority view is attached). */
  readonly authorityRoot: string | null
  /** Active topic bindings commitment at this snapshot. */
  readonly bindingsRoot: string
  /** Registered incremental Prolly view roots at this snapshot (`<domain>:<relation> -> root`). */
  /** All active topic names captured in this snapshot (genesis + dynamically bound topics). */
  readonly topics: readonly string[]
  topic<T = unknown>(name: string): T | undefined
  query<T = unknown>(topic: string, input?: unknown): Promise<T>
  /** Execute multiple topic queries against this pinned snapshot in one round trip. */
  queryMany(requests: readonly LogReadViewQuery[]): Promise<readonly LogReadViewQueryResult[]>
  /**
   * Run a read-only SQLite `JOIN` / analytical query across committed SQLite-CAS topics from
   * one or more domains in this pinned snapshot (`docs/CROSS_DOMAIN.md §3.1`).
   * Reference tables as `<alias>.<table>` (or `<alias>__<table>`).
   */
  sqlJoin<T = Record<string, unknown>>(sources: SqlJoinSources, sql: string, params?: readonly JsonValue[]): Promise<SqlJoinResult<T>>
  /** The fact id of `topic`'s last accepted write at this revision (`null`: none yet): what `LogSubmission.expects` names. */
  topicLastOpId(topic: string): string | null
  /** What an answer of `topic` rests on at this revision. `null`: the log has no such topic. */
  topicSource(topic: string): ReadTopicSource | null
  /** The writes this revision folded, in fold order, a page at a time (`LogEvents`). */
  readEvents(options?: LogReadEventsOptions): Promise<LogEvents>
  /**
   * What this revision's state of the domain of `name` rests on, by default the root's (docs/FINALITY.md "Read evidence"): its final
   * and provisional facts, how it was computed and how much history this device holds, as of the
   * capture. `undefined` for a domain the view does not show (the authority domain: `finality`).
   */
  evidenceForDomain(name?: string): DomainReadEvidence | undefined
  /** Whether somebody had this word there at this revision (`LogApplicationSession.can`). */
  can(word: string, asking?: AskingRight): boolean
  /** `LogApplicationSession.needOf`, of the program that answers at this revision. */
  needOf(topic: string, command: string): Promise<string | null>
  release(): void
}

/** What a view shows of any place, the log or a branch. What only the log has is how final it is, and the writes of others: a branch has its own as `pending`. */
export type LogPlaceView = Omit<LogReadView, 'readEvents' | 'evidenceForDomain'>

/** A read of a past moment (`LogApplicationSession.readViewAt`): the view, the moment it shows, and what it cost. */
export interface LogMomentView extends LogReadView {
  readonly at: LogMoment
  readonly cost: LogMomentCost
}

/** One update of a write a revision folded (`LogReadView.readEvents`). */
export interface LogEvent {
  /** `<opId>:<partIndex>`. */
  readonly id: string
  /** The write's fact id (`LogOperation.id`). */
  readonly opId: string
  /** The request it carries (`LogOperation.operationId`): the caller's operation id, else a random one. */
  readonly operationId: string
  readonly partIndex: number
  /** Who wrote it, by the id of their key. */
  readonly author: string
  readonly authorTimeMs: number | null
  readonly topic: string
  readonly command: string
  /** The update's input (the reducer's `tx.payload`). */
  readonly payload: unknown
  /** Its outcome in this revision's fold. */
  readonly outcome: 'accepted' | 'rejected' | 'fuel_exhausted'
  readonly reason: string | null
  /** The right that was missing, where that is why. */
  readonly lacks?: Lacks
  /** The topic whose program refused it, if that is one below `topic`. */
  readonly at?: string
  /** Whether it is final (inside its domain's final cut; its outcome can no longer change). */
  readonly final: boolean
}

export interface LogReadEventsOptions {
  /** Keep updates of these topics. */
  readonly topics?: readonly string[]
  /** The previous page's `cursor` (omit to start at the first write). */
  readonly cursor?: string
  /** Events per page (default 100, at most 1000). */
  readonly limit?: number
}

/** A page of events: `cursor` continues it on the same view, while `hasMore`. */
export interface LogEvents {
  readonly revision: LogRevision
  readonly events: readonly LogEvent[]
  readonly hasMore: boolean
  readonly cursor: string | null
}

/** Alias naming the immutable captured-revision contract. */
export type SnapshotHandle = LogReadView

export type { AskingRight } from './asked-right.js'
export type { LogSignal, LogSignalSendOptions, LogSignalDiagnostics, LogPresenceEntry, LogPresenceMember, LogSignalSiblings, LogSignalSiblingsFactory } from './log-signals.js'
export { LOG_PRESENCE_TOPIC, LOG_RTC_SIGNAL_TOPIC, LOG_ALL_TOPICS, MAX_PRESENCE_STATE_BYTES } from './log-signal-constants.js'

/**
 * `app.signals`: live signals, each a frame signed by the sending device (`log-signal-frame.ts`)
 * and verified on receipt whatever path it took; on a private log the payload is sealed under its
 * key group. Topics are groups: subscribing to a topic (or `join`) joins it, and a frame goes only
 * to the members that joined its topic, over links among them first and the service relay for
 * members no link reaches. On a public log guests may listen, and may send when anyone can write
 * as a guest. Never stored.
 */
export interface LogSignalsApi {
  readonly available: true
  /** `peers` while the session runs the peer mesh (`peers` option), else `relay`. */
  readonly delivery: 'peers' | 'relay'
  /** This session's id among the device's sessions (each tab or process has its own): signed into its frames. */
  readonly session: string
  /**
   * Whether this device may send (a reader, or a guest where anyone may write). A visitor on a page
   * it only reads hears signals and sends none: `send` fails with `SIGNAL_UNAUTHORIZED` at once,
   * and its presence and mesh stay silent.
   */
  readonly canSend: boolean
  /** Sign and send; resolves once handed to links and the relay (no receipt). */
  send(topic: string, payload: unknown, options?: LogSignalSendOptions): Promise<{ readonly seq: number }>
  /** Signals of `topics` (every application topic when omitted) until `signal` aborts; joins their groups meanwhile. */
  subscribe(options?: { readonly topics?: readonly string[]; readonly signal?: AbortSignal }): AsyncIterable<LogSignal>
  /** Join a topic's group without subscribing (presence says so; the mesh links group members). Returns the leave. */
  join(topic: string): () => void
  /** Leave a topic's group once (each `join` counts). */
  leave(topic: string): void
  /** Topics this device joined. */
  joined(): readonly string[]
  /** Counters of sent, delivered, forwarded and dropped frames (by reason). */
  diagnostics(): LogSignalDiagnostics
}

/** `app.presence`: one signed, latest-value-per-device presence with a TTL. */
export interface LogPresenceApi {
  /** Publish this device's state (JSON, at most 1 KiB; null clears it). */
  set(state: unknown): Promise<void>
  /** This device's state as last set. */
  readonly state: unknown
  /** Start publishing this device's presence without a state. */
  start(): void
  /**
   * The latest unexpired presence of every device but this session (offline ones until they
   * expire), this device's other sessions (tabs) merged into its own entry.
   */
  list(): readonly LogPresenceEntry[]
  /** Devices online now other than this session: this device too while another of its tabs is online. */
  online(): readonly LogPresenceEntry[]
  get(device: string): LogPresenceEntry | undefined
  /** Each session's presence (a device's tabs and processes each publish their own; `list` merges them per device). */
  members(): readonly LogPresenceMember[]
  onChange(listener: (entries: readonly LogPresenceEntry[]) => void): () => void
  readonly ttlMs: number
}

/** `app.peers`: the peer mesh's links (empty, and `connect` refused, without the `peers` option). */
export interface LogPeersApi {
  readonly enabled: boolean
  /** Linked peers now. */
  list(): readonly LogPeerInfo[]
  onChange(listener: (peers: readonly LogPeerInfo[]) => void): () => void
  /**
   * The open link to `peer` (to its `session`, else to the one of its sessions linked longest): a
   * `LogPeerConnection` (its `session` has `app:*` streams and media) or, in a Worker, a
   * `WorkerLogPeerConnection`.
   */
  connection(peer: string, session?: string): LogPeerLinkConnection | undefined
  /**
   * Link `peer` beside the neighbourhood until `signal` aborts (the peer must ask too, or have
   * room); resolves once open. `session`: that session of `peer` alone (as its presence member
   * names it), else each of its online sessions.
   */
  connect(peer: string, options?: { readonly signal?: AbortSignal; readonly session?: string }): Promise<LogPeerLinkConnection>
  /**
   * Attach an already-opened direct peer connection (e.g. from serverless `createManualPeerOffer` /
   * `acceptManualPeerOffer`) to the session's peer mesh so facts, content, presence and live signals
   * flow over it immediately. A session opened without `peers` has them from then on. Resolves to what takes it off again.
   */
  attach(connection: LogPeerLinkConnection, options?: { readonly signal?: AbortSignal }): Promise<() => Promise<void>>
  /** Resolves once every link's fact exchange is idle. */
  settled(): Promise<void>
  /** Dials this device started, dials it made in answer to a peer's hello, and dials that failed. */
  diagnostics(): { readonly dials: number; readonly answered: number; readonly failed: number }
  /**
   * Replace the ICE input (`peers.ice`) for the dials from now on, for example when the host's
   * TURN credentials were renewed. Open links keep theirs.
   */
  setIce(ice: LogPeersIce | undefined): void
}

/**
 * `app.network`: take this session off the network and back. While paused it holds no peer links
 * and dials no one, keeps no signal stream, syncs nothing with the service, and sends its signals
 * and presence to its sibling sessions on this machine alone; writes stay queued
 * (`status.pendingOperations`) and the state stays readable. `resume` links, announces and syncs
 * again. `status.network` says which it is.
 */
export interface LogNetworkApi {
  /** Resolves once every peer link closed. */
  pause(): Promise<void>
  resume(): void
  readonly paused: boolean
}

export type { LogPeerInfo, LogPeerLinkConnection, LogPeersIce, LogPeersOptions } from './log-peer-mesh.js'

/**
 * The signal stream is a session's only channel to the relay. When it drops, or will not open, the
 * session opens another after `SIGNAL_STREAM_RETRY_MS`, doubling with each failure in a row up to
 * `SIGNAL_STREAM_RETRY_MAX_MS` (a quarter more at random, so members part from a shared outage at
 * different times). After `SIGNAL_STREAM_PATIENT` failures (about two minutes) the stream is likely
 * blocked where this device is, not briefly down: the wait goes on doubling, up to
 * `SIGNAL_STREAM_BLOCKED_MS`. Its links carry signals among members meanwhile.
 */
export const SIGNAL_STREAM_RETRY_MS = 250
export const SIGNAL_STREAM_RETRY_MAX_MS = 4_000
/** A service that has given no answer for so long, whatever was tried, is one that those who sign go on without. One that restarts is back before. */
export const SERVICE_SILENT_MS = 30_000
export const SIGNAL_STREAM_PATIENT = 32
export const SIGNAL_STREAM_BLOCKED_MS = 60_000
/** A stream open at least this long ended normally; one that closed sooner counts as a failed attempt (a server that keeps closing them). */
export const SIGNAL_STREAM_STABLE_MS = 30_000
/** How many syncs in a row come one interval apart while something waits, before they back off. */
const WAIT_PROMPT_TRIES = 5
/**
 * How long a key delivery or rotation holds up the next one, and how long a sync waits for its own
 * delivery: one that takes longer (a request nobody answers) goes on by itself, and the next begins.
 */
const KEY_WORK_PATIENCE_MS = 20_000
/**
 * Several members online may each owe the same key. They take turns, in the order of their device keys:
 * the first delivers at once, each next one this much later, if it is still missing then
 * (`#keyTurn`). The order counts `KEY_TURNS_MAX` of them; the rest go with the last.
 */
const KEY_TURN_MS = 1_500
const KEY_TURNS_MAX = 8
/** Lockboxes the notices named (`LogChangeNotice.lockboxes`) that are kept until this device looks. */
const KEYS_STORED_MAX = 4_096
/** Roots per `publishContent` when a sync sends content that waited (a service takes up to 4096). */
const PUBLISH_ROOTS_PER_REQUEST = 1_024
/**
 * A member with links that hears the log's change notice waits this
 * long for its links to bring what the notice names (`LogChangeNotice`, by `noticeTag`), then syncs
 * unless it holds every tag named (`LogSession.holdsTag`; those of a private domain it cannot read
 * aside): a writer outside the mesh, or a fact no link passed on, is fetched at once. When its links carried the change it syncs at most every
 * `CHANGE_SYNC_LINKED_MS` (finality comes with the votes its links pass on).
 */
const CHANGE_LINK_GRACE_MS = 400
/** One that votes waits less: everybody waits for its votes. */
const CHANGE_VOTER_GRACE_MS = 100
const CHANGE_SYNC_LINKED_MS = 10 * 60_000
/** The service tells everybody of a write, its author too. Where that takes longer, the stream is dead and doesn't show it. */
const OWN_NOTICE_MS = 10_000

const isRecordLike = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value)
const NOTICE_TAG = new RegExp(`^[0-9a-f]{${NOTICE_TAG_HEX}}$`, 'u')
/** Tags the notices of one grace period name at most before the member just syncs. */
const CHANGE_NAMED_MAX = 4 * NOTICE_MAX_ENTRIES

const noticeTagList = (tags: unknown): tags is string[] => Array.isArray(tags) && tags.length <= NOTICE_MAX_ENTRIES && tags.every(t => typeof t === 'string' && NOTICE_TAG.test(t))

/**
 * The tags a change notice names (`LogChangeNotice`), each with its domain when the notice gives one
 * (`sealed`; `null`: a public domain), or `null` when it does not name all it reports.
 */
function noticeTags(notice: unknown): [string | null, string][] | null {
  if (!isRecordLike(notice) || !noticeTagList(notice.entries)) return null
  const out: [string | null, string][] = notice.entries.map(tag => [null, tag])
  if (notice.sealed === undefined) return out
  if (!Array.isArray(notice.sealed)) return null
  let count = 0
  for (const part of notice.sealed as unknown[]) {
    if (!Array.isArray(part) || part.length !== 2 || typeof part[0] !== 'string' || !noticeTagList(part[1])) return null
    count += part[1].length
    for (const tag of part[1]) out.push([part[0], tag])
  }
  return count > NOTICE_MAX_ENTRIES ? null : out
}

/** The domains a change notice is about, or null where it doesn't say. */
const noticeDomains = (notice: unknown): readonly string[] | null =>
  isRecordLike(notice) && Array.isArray(notice.domains) && notice.domains.every(domain => typeof domain === 'string') ? notice.domains : null

interface StoredOperation {
  readonly domain: string
  readonly factId: string
  readonly parts: number
  /** What its programs know its commands by (`LogOperation.commandIds`). */
  readonly commandIds: readonly string[]
  readonly authorTimeMs: number
  readonly visibility: 'public' | 'encrypted'
  /** Facts it was signed as before (`LogOperationInspection.revisions`). */
  readonly revisions?: readonly RefusedRevision[]
}

/** A command `LogApplicationSession.history()` lists: final, or provisional in the current fold. */
export interface LogHistoryCommand extends SettledCommand {
  /** Whether it is final (its place and outcome never change); otherwise provisional. */
  readonly final: boolean
}

/** One page of `LogApplicationSession.history()`. */
export interface LogHistoryPage {
  readonly commands: readonly LogHistoryCommand[]
  /** Where the next page starts (pass it as `cursor`). */
  readonly next: string
  /** More commands were found past this page. */
  readonly more: boolean
}

export interface LogApplicationStatus {
  readonly phase: 'ready' | 'closed'
  /** The fold's state is readable (always, once open). */
  readonly database: 'ready'
  /** Whether this session syncs with the service (false while offline or paused). */
  readonly online: boolean
  /**
   * `paused` after `app.network.pause()` (no links, no signal stream, no sync), `offline` after
   * `setOnline(false)` (no sync with the service), else `online`.
   */
  readonly network: 'online' | 'offline' | 'paused'
  /** Peer links open now (0 without the `peers` option, and while paused). */
  readonly links: number
  /** Whether the service's signal stream is open (signals, presence and change notices arrive on it). */
  readonly signalStream: boolean
  /** Writes of this device the log does not have yet: not sent, or refused as late or past a guest limit and about to be written again. */
  readonly pendingOperations: number
  /** Intra-log outbox courier diagnostics (pending deliveries, rows ready for ack GC, and last courier error). */
  readonly outbox: { readonly pending: number; readonly ackDue: number; readonly lastError: string | null }
  readonly lastSyncAtMs: number | null
  readonly syncError: string | null
  /**
   * What the log says of this device where it does not let it read: whether it waits to be let in, was removed, or is
   * nobody the log knows. Null while it reads, and before the service was asked.
   */
  readonly standing: LogStanding | null
  /**
   * What this device still needs to do all that its person may (docs/AUTHORITY_MODEL.md §2.15): so far only a sign-in says whose it is, so it reads and
   * writes, and lets nobody in, removes nobody and sets nothing. Null: nothing, or it isn't known yet, for a
   * moment after the device came in. `confirmDevice` does it.
   */
  readonly confirm: ConfirmNeeds | null
  /** Last failed content upload while local roots are still waiting for publication. */
  readonly contentPublishError?: string
  /** Last failed idle job. A demand read can retry the same content. */
  readonly lastPrefetchError?: string
  readonly canAuthor: boolean
  /**
   * This device waits for a group key (`missingKeys` is not empty): it stopped reading at a fact it
   * holds no key for (`LogSession.awaitingKeys`), holds nothing yet of a domain it may read but has
   * no key for (the domain waits for the key to start from its checkpoint), lacks the current
   * epoch's key of a group it is entitled to (`holdsGroup`), or holds writes of its own that cannot
   * go out until a key comes (`LogSession.writesAwaitingKeys`). A member that holds the key seals
   * it to this device. Until then the state shows what came before, and those writes stay queued.
   */
  readonly awaitingKeys: boolean
  /**
   * The group keys this device waits for, each group and epoch once, sorted:
   * of facts it stopped reading at, of the current epoch of each group it is entitled to, and of
   * its own unsettled writes. Empty while it holds every key it needs.
   */
  readonly missingKeys: readonly { readonly group: string; readonly epoch: string }[]
  /**
   * Domains this device may read whose data is not here yet: a new device starts them from their checkpoint, which it reads beside
   * `sync()`. Until then `topic()` and views show them as if nobody had written, so show that they load and not that they are empty. Who asks for one
   * (`query`, `simulate`, a branch, what a write came to, a view with `topics`) gets the answer when the checkpoint is here. A domain
   * without its key is under `missingKeys` instead. `caughtUp()` waits for them.
   */
  readonly arriving: readonly string[]
  /**
   * The group keys this device owes members and could not deliver yet (`missingKeys` on the other
   * side): the service holds no lockbox of them, or did not answer. It looks again whenever the log or
   * the keys it holds change, and keeps trying while any is owed. Empty once each is delivered, on a
   * device that may not deliver keys, and until it first asked the service.
   */
  readonly owedKeys: readonly { readonly group: string; readonly epoch: string; readonly principalHex: string }[]
  /**
   * Domains whose fold stopped before a fact on a fault of this device (`LogSession.interruptedFolds`):
   * waiting for content it could not fetch (`reason: 'missing-content'`, `missing` names it), after
   * a host fault, or on a step of another device nobody has claimed yet (`derivation-pending`,
   * `derivation` names it: show it as pending). The state shows what came before that fact; it goes
   * on by itself, and `operations.retry` or a sync tries at once. Empty while nothing waits.
   */
  readonly interruptedFolds: readonly (FoldInterruption & { readonly domain: string })[]
  /**
   * Domains whose fold this device couldn't save, and why (`LogSession.unsavedFolds`): the log is all here and shown right, and opens slower until a save succeeds. A fault to report, not something people can do anything about.
   */
  readonly unsavedFolds: readonly { readonly domain: string; readonly reason: string }[]
  /**
   * States that enough of the log's signers signed and that this device's own reading of the log contradicts (`LogSession.wrongRoots`).
   * Somebody who signs for the log lied or lost their key: this has to be shown to people.
   */
  readonly wrongRoots: readonly WrongRoot[]
  /**
   * Content that programs of this device name, as an image, and that the service lacks (`LogSession.hostLacks`): no other device can run them, and
   * those that try wait until it comes. Worth telling whoever set up the page: `session.publishContent` puts it there.
   */
  readonly hostLacks: readonly string[]

  /**
   * The service answered that it does not hold the log (`LOG_NOT_FOUND`: its store was lost, or the
   * log deleted). A device that has enough of it (`canRestoreHost`) gives it back with
   * `addHost()`.
   */
  readonly hostMissing: boolean
  /**
   * The service got this log back from a device's copy after it lost it. It signs nothing in it, so what is written since isn't
   * final. A device that holds more than that copy adds it by itself as it syncs (`LogSession.addToRestored`).
   */
  readonly hostRestored: boolean
  /** While the service has a log that was given back: how many entries held here it isn't known to have. Until they are there, only this device has them. */
  readonly onlyHere: number
  /**
   * How many changes of the page's authority made on this device aren't in force for everybody yet, or have no effect (`ownChanges`):
   * somebody removed, say, whom others still let in.
   */
  readonly ownChanges: number
  /**
   * The service answered that the log is gone for good (`LOG_GONE`: the page it belonged to was
   * deleted). This session asks no more, on no timer and with no signal stream, until someone asks
   * it to: `sync()`, a write, `operations.retry`, `setOnline(true)` or `network.resume()`. What the
   * device holds stays readable.
   */
  readonly hostGone: boolean
  /** This device can give the log back to the service (`LogSession.canRestoreHost`). */
  readonly canRestoreHost: boolean
}

const OPEN_LOG_APPLICATION_OPTIONS = optionKeys<OpenLogApplicationOptions>()([
  'genesis', 'begins', 'identity', 'orderingKey', 'gatherMs', 'validates', 'engine', 'tagsFrom', 'host', 'store', 'signing', 'cas', 'reducerHost', 'processWorkers', 'finalityJets', 'builtins', 'prefetch', 'idlePrefetch', 'residentTopics', 'topicAffinity',
  'derive', 'syncIntervalMs', 'now', 'writeTarget', 'checkpoints', 'firstQueries', 'onPictures', 'peers', 'presence', 'bootAuthenticated', 'deferSync', 'lockboxes', 'preloadedBoot', 'hosts',
])
const CHECKPOINT_OPTIONS = optionKeys<NonNullable<OpenLogApplicationOptions['checkpoints']>>()(['trust', 'publishEvery', 'quietMs', 'minIntervalMs', 'serviceWaitMs', 'checkAfterMs', 'checkEntries'])
const PEERS_OPTIONS = optionKeys<LogPeersOptions>()([
  'ice', 'createPeerConnection', 'endpoint', 'timeoutMs', 'lingerMs', 'retry',
])
const PEERS_RETRY_OPTIONS = optionKeys<NonNullable<LogPeersOptions['retry']>>()(['baseMs', 'maxMs'])
const PRESENCE_OPTIONS = optionKeys<NonNullable<OpenLogApplicationOptions['presence']>>()(['ttlMs', 'siblings'])

/** Refuse `LogApplicationSession.open` options with a key they do not know (`OPTION_UNKNOWN:<key>`), at each level. */
function assertOpenLogApplicationOptions(options: OpenLogApplicationOptions): void {
  const where = 'LogApplicationSession.open'
  assertKnownOptions(options, OPEN_LOG_APPLICATION_OPTIONS, where)
  assertDeriveOptions(options.derive, `${where} derive`)
  assertKnownOptions(options.checkpoints, CHECKPOINT_OPTIONS, `${where} checkpoints`)
  assertKnownOptions(options.peers, PEERS_OPTIONS, `${where} peers`)
  assertKnownOptions(options.peers?.retry, PEERS_RETRY_OPTIONS, `${where} peers.retry`)
  assertKnownOptions(options.presence, PRESENCE_OPTIONS, `${where} presence`)
}

export interface OpenLogApplicationOptions {
  readonly genesis: DomainLogGenesis
  /** The log's first entries, where this device just made it and no host has it yet (`LogSessionOptions.begins`). */
  readonly begins?: LogSessionOptions['begins']
  readonly identity: LogPrincipalIdentity
  /** The key this session orders with (`LogSessionOptions.orderingKey`). */
  readonly orderingKey?: LogSessionOptions['orderingKey']
  readonly gatherMs?: LogSessionOptions['gatherMs']
  /** Whether this device votes where members vote while they are there; `validate` changes it later. */
  readonly validates?: LogSessionOptions['validates']
  /** From how many voters on votes go by tag (`LogSessionOptions.tagsFrom`). */
  readonly tagsFrom?: LogSessionOptions['tagsFrom']
  readonly engine?: LogSessionOptions['engine']
  readonly host?: LogServiceApi | null
  /** The device's store: session state and content (programs, SQLite pages). */
  readonly store: BytesStore
  /** What `orderingKey` signed (`LogSessionOptions.signing`): give it wherever that key settles a domain's batches, alone or in a committee. */
  readonly signing?: LogSessionOptions['signing']
  /** Content store (defaults to one over `store`). */
  readonly cas?: ContentAddressedStore
  /**
   * Where reducer calls and derivation runs go (docs/KERNEL_WORKER.md). Default:
   * `defaultReducerHost()`, the tab owner's reducer worker pool in a browser page Worker
   * (`serveTabWorkerOwner`), else the same host on its in-process endpoint. Pass
   * `createNodeReducerHostAt(...)` for worker threads in Node.
   */
  readonly reducerHost?: ReducerHost
  /**
   * Process workers for off-thread CAS hashing/compression, module emission, and parallel WASI processes. A reducer
   * worker starts its own; these serve a `reducerHost` default without worker threads (Node).
   */
  readonly processWorkers?: ProcessWorkers
  /** The registry finality verifier jets are asked from first (`LogSessionOptions.finalityJets`). */
  readonly finalityJets?: LogSessionOptions['finalityJets']
  /**
   * The device's heavy builtins (`chronolog:sqlite`), loaded when a program
   * first needs one or a hint asks (docs/PERFORMANCE.md, "Lazy builtins"). Default:
   * `createBuiltinRuntime()`.
   * One runtime may serve every session of a page's worker.
   */
  readonly builtins?: BuiltinRuntime
  /**
   * Builtins this page is known to use (`['chronolog:sqlite']` for a SQL page): their code loads at
   * low priority while the session boots. `false` turns every prefetch hint off (declared, recent
   * and the service's); loads a program needs still happen.
   */
  readonly prefetch?: readonly string[] | false
  /** Idle prefetch (`LogSessionOptions.idlePrefetch`): its budget and data saver. `prefetch: false` turns it off. */
  readonly residentTopics?: readonly string[]
  /** Per-topic interest group & sparing background update configuration (`app.interests`). */
  readonly topicAffinity?: TopicAffinityOptions
  readonly idlePrefetch?: LogSessionOptions['idlePrefetch']
  /** Who this device believes about derivations (`chronolog:derive`), and where it runs them (`LogSessionOptions.modules.derive`). */
  readonly derive?: NonNullable<LogSessionOptions['modules']>['derive']
  /** Background sync period while online (default 2 s); 0 syncs only on writes and `sync()`. */
  readonly syncIntervalMs?: number
  /** Other hosts that keep the log, for a device that hasn't read yet which ones it lists (`HostChoice`). */
  readonly hosts?: LogHostsOptions
  readonly now?: () => number
  /**
   * Where writes go by default (`LogSubmission.target`): `family` writes every public-domain
   * command so the log's copies can follow it and merge back (private domains stay `log`).
   */
  readonly writeTarget?: 'log' | 'family'
  /**
   * Checkpoints, the default way into a log: an empty domain starts from the newest checkpoint
   * claimed by an owner or admin of the log and fetches only what came after it (`trust:
   * 'admins'`, the default); `'none'` replays every domain from the genesis (Paranoid pages).
   * `publishEvery`: an owner or admin device publishes a checkpoint of a domain once that many
   * facts settled past the last one (default 256; 0 never), or once the runs of fewer took long
   * (`CHECKPOINT_TAIL_FUEL`), once many votes did
   * (`CHECKPOINT_VOTES`), or once any did and nothing more for `quietMs` (default 15 s) and the last
   * one is five minutes old (`CHECKPOINT_RENEW_MS`), so a small page has one too. An invitation, and a key sealed to a new device, wait for no quiet. `minIntervalMs` also spaces
   * publications by elapsed time (default 0); a withdrawal does not wait, and neither does a tail
   * of `CHECKPOINT_TAIL_BOUND` times `publishEvery` settled facts, so a busy domain's readers never
   * fold more than that after its last checkpoint, however long the interval. What the interval
   * held back is published when it ends, with or without another write.
   * `serviceWaitMs`: how long an empty domain waits for the service's checkpoint (default 10 s).
   * While the service does not answer (a failed boot, or none within the wait), the device asks its
   * linked peers for the checkpoints they offer and installs one through the same checks; once the
   * wait is over and its linked peers were asked, it reads the domain from them whatever they offer.
   * `checkAfterMs`, `checkEntries`: so long after it opened, a device that took states on others' signatures reads the
   * entries under them and checks them itself (`LogSession.checkBases`, default 10 s), if they are no more than that many
   * (default `CHECK_ENTRIES`; 0 never). What it shows doesn't wait for that; what it finds wrong is in `status.wrongRoots`.
   */
  readonly checkpoints?: { readonly trust?: 'admins' | 'none'; readonly publishEvery?: number; readonly quietMs?: number; readonly minIntervalMs?: number; readonly serviceWaitMs?: number; readonly checkAfterMs?: number; readonly checkEntries?: number }
  /**
   * What the page asks right after it opened, in its own words and so the same on every device. A checkpoint this
   * device publishes brings the parts of the state these queries read before all others, and a picture of the answers. A wrong list costs a new device time and nothing else.
   */
  readonly firstQueries?: readonly PictureQuestion[]
  /** Called with the pictures beside the checkpoints this device is about to start from, checked: what the page draws until it has the state (`openPictures`). */
  readonly onPictures?: (set: PictureSet) => void
  /**
   * Run the peer mesh: link online readers directly (WebRTC) and carry facts and signals over the
   * links (`log-peer-mesh.ts`). `ice` is the page's ICE input (an `RTCConfiguration`, or a function
   * returning one per dial, e.g. from the host's ICE endpoint); a session in a Worker passes the
   * page's `endpoint`. Off by default. See docs/PAGE_PEERS.md.
   */
  readonly peers?: LogPeersOptions
  /**
   * Presence (`app.presence`): how long a published state lives (default 30 s; refreshed every third
   * of it). `siblings`: the channel this session's signals and presence reach the device's other
   * sessions on this machine by (tabs of a browser profile; default the platform's
   * `BroadcastChannel`, null for none).
   */
  readonly presence?: { readonly ttlMs?: number; readonly siblings?: LogSignalSiblingsFactory | null }
  /**
   * Whether cold `boot` is signed (default `true`). Pass `false` for a brand-new
   * anonymous device opening a public page so its initial cold boot uses cacheable GET.
   */
  readonly bootAuthenticated?: boolean
  /**
   * When `true`, skip the eager initial `#kick(0)` sync during `open()` (e.g. when the caller
   * immediately calls `join()` on a private log so it does not fire a doomed pre-join `boot` +
   * `standing` round-trip before `selfAdmit`).
   */
  readonly deferSync?: boolean
  /** The keys that came with this device's join (`LogEntered.lockboxes`), where it joined before it opened the log. */
  readonly lockboxes?: readonly GroupLockbox[]
  /** Optional first boot answer piggybacked onto `LogEntrance.join(..., boot)` so opening skips a duplicate `/boot` RTT. */
  readonly preloadedBoot?: BootResponse
}

const commandIdsOf = (entry: LogEntry): string[] => (entry.takes?.entry ?? entry).commands.map((_, i) => commandIdOf(entry, i))

const outcomeOf = (opId: string, revision: LogRevision, outcomes: readonly CommandOutcomeRecord[]): LogMaterialized => {
  // A refused write names its cause: the part that refused, not the parts rolled back with it
  const refused = outcomes.find(o => o.status !== 'accepted' && o.reason !== 'ATOMIC_FACT_ROLLED_BACK')
    ?? outcomes.find(o => o.status !== 'accepted')
  return refused === undefined
    ? { opId, revision, outcome: 'accepted', rejectionCode: null }
    : { opId, revision, outcome: 'rejected', rejectionCode: refused.reason ?? refused.status, ...(refused.lacks === undefined ? {} : { lacks: refused.lacks }), ...(refused.at === undefined ? {} : { rejectedAt: refused.at }) }
}

/**
 * The events of folded commands across domains: final writes in authored order (author time, then
 * domain, as `history` pages them), then provisional ones by author time; one event per update.
 */
function foldedEvents(commands: readonly FoldedCommand[]): readonly LogEvent[] {
  const order = (c: FoldedCommand): readonly [number, number, number, number] => [c.final ? 0 : 1, c.authorTimeMs ?? 0, 0, 0]
  const sorted = commands.map((c, i) => ({ c, i, k: order(c) })).sort((a, b) =>
    a.k[0] - b.k[0] || a.k[1] - b.k[1] || (a.c.domain < b.c.domain ? -1 : a.c.domain > b.c.domain ? 1 : 0) || a.k[2] - b.k[2] || a.k[3] - b.k[3] || a.i - b.i)
  const out: LogEvent[] = []
  for (const { c } of sorted) {
    c.parts.forEach((part, partIndex) => {
      if (part.outcome === undefined) return
      out.push(Object.freeze({
        id: `${c.factId}:${partIndex}`,
        opId: c.factId,
        operationId: c.operationId,
        partIndex,
        author: c.authorHex,
        authorTimeMs: c.authorTimeMs,
        topic: part.topic,
        command: part.command,
        payload: part.input === undefined ? null : structuredClone(part.input),
        outcome: part.outcome,
        reason: part.reason ?? null,
        ...(part.lacks === undefined ? {} : { lacks: part.lacks }),
        ...(part.at === undefined ? {} : { at: part.at }),
        final: c.final,
      }))
    })
  }
  return Object.freeze(out)
}

/** A group epoch's key that a member entitled to it may lack (`#keysOwed`). */
interface OwedKey {
  readonly group: string
  readonly epoch: string
  readonly key: Uint8Array
  readonly member: LogMember
  readonly wrapKeyHex: string
  /** `owedKeyId` */
  readonly id: string
  /** The member writes in a hidden-sender epoch: it gets a pseudonym with the key. */
  readonly pseudonym: boolean
}

/** Something about a group's keys that several devices may owe, by its name (`#keyTurn`). */
interface KeyWork { readonly name: string; readonly group: string }
/** All that one member is owed is one work: whoever hands it over may go offline before the next, and the newest key alone reads nothing written before it. A circle's keys only its members have. */
const keyWorkOf = ({ group, member }: OwedKey): KeyWork => ({ name: `keys:${isCircle(group) ? `${group}:` : ''}${member.principalHex}`, group })

/** One key for one member as the log names both: under a new wrap key it is owed anew. */
function owedKeyId(group: string, epoch: string, principalHex: string, wrapKeyHex: string): string {
  return `${group}@${epoch}:${principalHex}:${wrapKeyHex.slice(0, 16)}`
}

/** `work`'s result, or `KEYS_NOT_DELIVERED` after `ms`: the work itself goes on. */
async function within<T>(ms: number, work: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => { reject(Object.assign(new Error('KEYS_NOT_DELIVERED: the service did not answer yet'), { code: 'KEYS_NOT_DELIVERED' })) }, ms)
    ;(timer as { unref?: () => void }).unref?.()
  })
  try { return await Promise.race([work, late]) } finally { clearTimeout(timer) }
}

/** Run `work` after `before`, however that ends; it waits `KEY_WORK_PATIENCE_MS` at most. */
async function inTurn<T>(before: Promise<unknown>, work: () => Promise<T>): Promise<T> {
  await within(KEY_WORK_PATIENCE_MS, before).catch(() => undefined)
  return work()
}

/** Facts settled past a domain's last checkpoint before an owner or admin device publishes another. */
export const DEFAULT_CHECKPOINT_EVERY = 256
/**
 * A tail of this many times `publishEvery` settled facts is published without waiting for
 * `minIntervalMs`: the interval bounds what checkpoints cost, never how much a reader folds.
 */
export const CHECKPOINT_TAIL_BOUND = 8
/** A tail is also published, however few entries it has, once their runs computed this much, about a second for a device that starts before them, and the last one is a minute old. */
export const CHECKPOINT_TAIL_FUEL = 25_000
const CHECKPOINT_RUNS_MS = 60_000
/** How long a closing page waits for its host to answer what is under way. */
const CLOSE_WAIT_MS = 2_000
/** So long after it opened a device begins to check the states it took on others' signatures. */
export const CHECK_AFTER_MS = 10_000
/** A log with more entries under those is not read again from the start for it, unless the page says so. */
export const CHECK_ENTRIES = 5_000
/**
 * Votes past a domain's last checkpoint before another is published, facts or none: a
 * reader checks each of them, and a quiet domain is sealed for as long as others are written to. The
 * authority's checkpoint is small and nearly every log's authority is quiet, so it is renewed sooner.
 */
export const CHECKPOINT_VOTES = 64, AUTHORITY_CHECKPOINT_VOTES = 8
/** What a device knows of the last checkpoint of a domain. */
interface LastCheckpoint {
  /** Its cut. */
  readonly throughMs: number
  /** How many settled entries it covers. */
  readonly covers: number
  /** Up to how many settled entries none is owed: what it covers, or all that had settled when somebody else had published one or a try failed. */
  readonly settled: number
  /** How many withdrawn facts it leaves out. */
  readonly withdrawn: number
  /** The height it stands at in an ordered domain. */
  readonly height: number
  /** When this device published it or went on from it. */
  readonly atMs: number
  /** The cut when this device last tried to publish one, whatever came of it. */
  readonly triedMs: number
}
/** Why a checkpoint is owed: `facts`, what their `runs` computed, or `votes` past the last; `atOnce`: `minIntervalMs` does not hold it back. */
interface CheckpointOwed { readonly by: 'facts' | 'runs' | 'votes'; readonly atOnce: boolean }
/**
 * How long a domain settles nothing new before what it settled since its last checkpoint is published, however little
 * (`checkpoints.quietMs`): a new device reads one small checkpoint in place of the entries with their signatures.
 */
export const DEFAULT_CHECKPOINT_QUIET_MS = 15_000
/** So long after the last one it waits for that at least: a page that is written to now and then gives no checkpoint for each write, and until then a new device reads the few entries after it. */
export const CHECKPOINT_RENEW_MS = 5 * 60_000
/** Administrators' devices take turns at that, one more quiet time apart, up to this many. */
const CHECKPOINT_TURNS = 4
/** Where every device is approved, whoever is in by another log is out so long after the last word of it. */
const STRICT_AGE_MS = 14 * 86_400_000
/** How long each further signer waits for the ones before it to sign what changed in people's rights. */
const RIGHTS_TURN_MS = 1000, MAX_RIGHTS_TURNS = 5
/** Within this time a device says what it has heard of another log, unless somebody else does. */
const HEAR_SPREAD_MS = 2000
/** When outbox rows are looked at again that could not go. */
const OUTBOX_AGAIN_MS = 30_000
/** When a release is looked at again that the line's signers haven't signed yet. */
const RELEASE_AGAIN_MS = 30_000
/** How long an empty domain waits for the service's checkpoint before it reads from its linked peers (`checkpoints.serviceWaitMs`). */
export const DEFAULT_CHECKPOINT_SERVICE_WAIT_MS = 10_000
/** How long a peer checkpoint attempt waits for the links to carry the authority in first. */
const PEER_CHECKPOINT_SETTLE_MS = 5_000
/** A checkpoint bundle is put as content in parts of at most this size (under the blob limit). */
const CHECKPOINT_PART_BYTES = 8 * 1024 * 1024

function concatParts(parts: readonly Uint8Array[]): Uint8Array {
  if (parts.length === 1) return parts[0]!
  const out = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.byteLength
  }
  return out
}

const FACT_ID = /^[0-9a-f]{64}$/u

/**
 * A content mirror over the log service's public content (`getContent`, asked through `request`:
 * the session's shared requests): ciphertext for private content.
 */
function logContentMirror(request: (hashes: readonly string[]) => ReturnType<LogServiceApi['getContent']>, logId: string): CasMirrorClient {
  const MAX_BATCH = 8
  type Read = { hash: string; resolve(node: MirrorCasNode | null): void; reject(error: unknown): void }
  const inFlight = new Map<string, Promise<MirrorCasNode | null>>()
  let pending: Read[] = []

  const fetchBatch = async (batch: Read[]) => {
    try {
      while (batch.length > 0) {
        const { nodes, absent } = await request(batch.map(r => r.hash))
        const budget = { inflated: 0 }
        const remaining: Read[] = []
        for (const read of batch) {
          const node = nodes.find(n => n.hash === read.hash)
          if (node !== undefined) {
            const bytes = normalizeVerifiedCasNode(read.hash, node.encoded, undefined, budget)
            read.resolve(bytes === null ? null : { hash: read.hash, bytes })
          } else if (absent.includes(read.hash)) read.resolve(null)
          else remaining.push(read) // The byte cap stopped this answer before this hash.
        }
        if (remaining.length === batch.length) throw new Error('CONTENT_FETCH_NO_PROGRESS')
        batch = remaining
      }
    } catch (error) {
      for (const read of batch) read.reject(error)
    }
  }
  const flush = () => {
    const reads = pending
    pending = []
    // Sort before splitting so the same set of reads gives the same cache keys in any arrival order.
    reads.sort((a, b) => a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0)
    for (let i = 0; i < reads.length; i += MAX_BATCH) void fetchBatch(reads.slice(i, i + MAX_BATCH))
  }
  const unsupported = () => Promise.reject(new Error('LOG_CONTENT_MIRROR_READ_ONLY'))
  return {
    baseUrl: `log:${logId}`,
    fetchNode(hash) {
      const existing = inFlight.get(hash)
      if (existing !== undefined) return existing
      const read = new Promise<MirrorCasNode | null>((resolve, reject) => {
        pending.push({ hash, resolve, reject })
        if (pending.length === 1) queueMicrotask(flush)
      }).finally(() => inFlight.delete(hash))
      inFlight.set(hash, read)
      return read
    },
    async fetchSubgraph(hash) {
      const got = await request([hash])
      const budget = { inflated: 0 }
      return got.nodes.flatMap(n => {
        const bytes = normalizeVerifiedCasNode(n.hash, n.encoded, undefined, budget)
        return bytes === null ? [] : [{ hash: n.hash, bytes }]
      })
    },
    pushNode: unsupported,
    pushSubgraph: unsupported,
  }
}

const rootOf = (ref: BlobReference | string): string => (typeof ref === 'string' ? ref : contentRootOf(ref))

export interface LogContentGetOptions extends ContentGetOptions {
  /** First byte to read (public blobs). */
  readonly offset?: number
  /** Bytes to read from `offset` (public blobs). */
  readonly length?: number
}

export interface LogContentPutOptions extends ContentPutOptions {
  /**
   * The topic it is for: without a `visibility` it is as public as what is written there, and private content is for the readers of that topic's domain
   * (unless `group` names others). Without a topic it is private, for the readers of the log's first private domain.
   */
  readonly topic?: string
}

/** The content store and where it finds what this device lacks: what a session uses once it stores or reads content. */
const contentCode = () => Promise.all([import('./content.js'), import('./content-mirror.js')])

/** Content of a log: put here and on the log service (ciphertext for private content), read from either. */
export interface LogContent {
  put(input: ContentPutInput, options?: LogContentPutOptions): Promise<BlobReference>
  /** Resolve the default content visibility (`'public'` | `'private'`) of what is written to `topic` (by default the root). */
  visibilityFor(topic?: string): 'public' | 'private'
  /**
   * The bytes of public or private content. With `offset` or `length` (public blobs only), just
   * those bytes, fetching only the nodes on their path: a file's header costs a few small nodes,
   * not the file. A range past the end returns fewer bytes.
   */
  get(target: BlobReference | string, options?: LogContentGetOptions): Promise<Uint8Array | null>
  /** Whether the content is here or on the log service; asks the service for its root node only. */
  has(target: BlobReference | string): Promise<boolean>
  pin(target: BlobReference | string): Promise<void>
  unpin(target: BlobReference | string): Promise<void>
  isPinned(target: BlobReference | string): Promise<boolean>
  /** Content put here and not yet on the log service (retried on every sync). */
  readonly unpublished: number
  /** The content store of this device. Its code loads after the session opened, or with its first use. */
  store(): Promise<ApplicationContent>
}

const NO_ONE: ReadonlySet<PrincipalId> = new Set()

export interface RemovalOptions {
  /** A passkey, a recovery code, or both: they say yes to the step that takes the removed keys off the lists. */
  readonly proofs?: readonly OwnersKey[]
  /** A passkey in the approval window, beside them. It is asked once, for everything it is to sign. */
  readonly approved?: Approver
  /** Which passkey `approved` has, where there are several (`whoSigns().proofs`). */
  readonly passkey?: string
}

export interface OwnRemoval extends RemovedKey {
  /** The name of whoever did it. */
  readonly name?: string
  readonly own: boolean
  readonly signs: boolean
}
export interface Removed {
  /** From when on every reader refuses what the removed keys sign (`removeDevice`). */
  readonly refusedFromMs: number | null
  /** Whether the pages that go by this log hear of it now, or only once one of the devices that it names is open again. */
  readonly stands: RemovalStands
}

/** Whether something else stood in the way of a step that only comes along with another act: that act is done, and the step can be asked for again. */
const notOnSigners = (error: unknown): void => { if (!String((error as { code?: unknown })?.code).startsWith('SIGNERS_')) throw error }

/** The rules of the log don't take a change of its authority. */
class ChangeRefused extends Error {
  constructor(readonly code: string, readonly reason: string) { super(`${code}: ${reason}`) }
}
/** The same of an answer, with whose agreement it takes (`RuleAsksError`). */
function refusalOf(res: { readonly code: string; readonly reason?: unknown } & RuleAsks): ChangeRefused {
  const { rules, together, assertions } = res, err = new ChangeRefused(res.code, typeof res.reason === 'string' ? res.reason : '')
  return res.code !== 'AUTHORITY_RULE_ASKS' ? err : Object.assign(err, { rules: rules ?? [], assertions: assertions ?? [], ...(together === undefined ? {} : { together }) })
}

/** What begins a domain at a name: what it says, and where it has readers of its own, that whoever was given something above has it there only if they govern there (docs/POWERS.md §2). */
const beginning = (topic: string, settings: TopicOptions): readonly AuthorityAssertion[] => [
  { relation: 'settings', topic, ...topicSettingsOf(topic, settings) },
  ...(settings.readers === undefined || settings.readers === 'public' ? [] : [ruleStatement(onlyHere(topic))]),
]

/** What a page does now and then about who somebody is. */
const devices = () => import(/*! @chronolog-lazy */ './device-acts.js')
const sharedBranches = () => import(/*! @chronolog-lazy */ './shared-branch.js')
const deviceNumbersFile = () => import(/*! @chronolog-lazy */ './device-number.js')
const privateSteps = () => import(/*! @chronolog-lazy */ './private-steps.js')

export class LogApplicationSession {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly cas: ContentAddressedStore
  readonly #sandbox: ReducerSandbox
  readonly #localBranches = new Set<LogBranch>()
  #hints: LogBuiltinHints | null = null
  /**
   * The heavy builtins this session's programs load on demand, with their load state and progress
   * (`state()`, `progress('chronolog:sqlite')`, `subscribe()`): "Loading SQLite (1 of 2 MB)"
   * instead of a page that looks frozen.
   */
  builtins!: BuiltinRuntime
  readonly #changeListeners = new Set<(change: LogChange) => void>()
  readonly #lifetime = new AbortController()
  /** Aborts when the session closes. */
  readonly signal: AbortSignal = this.#lifetime.signal
  readonly #store: BytesStore
  readonly #operations = new Map<string, StoredOperation>()
  #revision = 0
  readonly #statusListeners = new Set<(status: LogApplicationStatus) => void>()
  readonly #settleWaiters = new Map<() => void, string>()
  /** Callers awaiting a write's local outcome (`materialized`): woken by every change, never a sync. */
  readonly #foldWaiters = new Map<() => void, string>()
  readonly #due = new DueWork()
  #syncing: Promise<void> | null = null
  #syncAgain = false
  /** Another cycle is asked for by something that whoever waits for a sync waits for too (`#kick`): not only by a write since (`#wrote`). */
  #unfinished = false
  /** The cycles that began, and whether the newest goes on with the work of the one before. */
  #cycles = 0
  #goesOn = false
  #lastSyncAtMs: number | null = null
  /** How many syncs the service answered; how many of them in a row left the same waiting (`#waitingFor`). */
  #synced = 0
  #broughtNothing = 0
  #lastWaited = ''
  #syncError: string | null = null
  #contentPublishError: string | null = null
  #lastPrefetchError: string | null = null
  #closed = false
  readonly #visibilityDocument = typeof globalThis.document?.addEventListener === 'function' ? globalThis.document : null
  #idleStreak = 0
  #retryAt = 0
  readonly #intervalMs: number
  readonly #writeTarget: 'log' | 'family'
  readonly #checkpointTrust: 'admins' | 'none'
  readonly #checkpointEvery: number
  readonly #checkpointMinIntervalMs: number
  readonly #checkpointQuietMs: number
  #firstQueries: readonly PictureQuestion[]
  readonly #checkpointServiceWaitMs: number
  /** By domain, what this device learned of its last checkpoint since it opened (`#lastCheckpoint`). */
  readonly #checkpoints = new Map<string, Partial<LastCheckpoint>>()
  /** How many entries of the log have settled, and since when it has been that many (`#quietIn`). */
  #settledSince = { count: -1, atMs: 0 }
  /** Whether somebody new is about to read the log: what settled is published without waiting for quiet. */
  #newReader = false
  /** Why the last checkpoint install or publish did not happen, by domain (diagnostics). */
  readonly checkpointNotes = new Map<string, string>()
  #outboxRunning = false
  #lastOutboxError: string | null = null
  /** Made with the first join. */
  #sqlJoinCache: SqlJoinCache | null = null
  /** Why this device's last checkpoint of a domain went out without a picture, by domain. */
  readonly pictureGaps = new Map<string, readonly PictureGap[]>()

  /**
   * How many of `domain`'s settled facts the newest checkpoint this device published or started
   * from covers (0: none), so a caller can tell how far behind the log's final facts it is.
   */
  checkpointedCount(name = ROOT_TOPIC): number {
    const domain = this.session.domainOf(name)
    return this.#lastCheckpoint(domain).covers
  }

  /** The newest checkpoint of `domain` that this device published, started from or heard of. */
  #lastCheckpoint(domain: string): LastCheckpoint {
    const base = this.session.checkpointBaseOf(domain), covers = base?.entryCount ?? 0
    return {
      throughMs: base?.throughMs ?? Number.NEGATIVE_INFINITY, covers, settled: covers, withdrawn: base?.withdrawn ?? 0, height: 0,
      atMs: Number.NEGATIVE_INFINITY, triedMs: Number.NEGATIVE_INFINITY, ...this.#checkpoints.get(domain),
    }
  }

  #noteCheckpoint(domain: string, learned: Partial<LastCheckpoint>): void {
    this.#checkpoints.set(domain, { ...this.#checkpoints.get(domain), ...learned })
  }
  readonly #unsubscribe: () => void
  readonly content: LogContent
  /** Made by its first use (`#contentStore`). */
  #contentMade: ApplicationContent | null = null
  #contentMaking: Promise<ApplicationContent> | null = null
  #contentClosed = false
  readonly #makeContent: () => Promise<ApplicationContent>
  readonly #unpublished = new Set<string>()
  readonly #openOptions: OpenLogApplicationOptions
  readonly #ownedReducerHost: ReducerHost | null

  private constructor(
    session: LogSession,
    options: OpenLogApplicationOptions,
    cas: ContentAddressedStore,
    sandbox: ReducerSandbox,
    ownedReducerHost: ReducerHost | null = null,
  ) {
    this.#ownedReducerHost = ownedReducerHost
    this.#pendingJoinBoot = options.preloadedBoot
    this.session = session
    session.checkEntries = options.checkpoints?.checkEntries ?? CHECK_ENTRIES
    const defaultGroup = (): string | undefined =>
      domainLabel(this.session.domains.find(d => domainLabel(d) !== 'public')) ?? this.session.authority?.latest().registers.groups.keys().next().value
    const logId = options.genesis.logId
    this.#makeContent = async () => {
      const [[{ ApplicationContent: Content }, { casMirrorContentSource }], contentKey] = await Promise.all([contentCode(), importSigningPrivateKey(options.identity.signingSeed, false)])
      const content = new Content({
        store: options.store,
        cas,
        identity: { publicKey: options.identity.publicKeyHex, privateKey: contentKey },
        storageId: `log:${options.genesis.logId}`,
        authority: {
          applicationId: options.genesis.logId,
          // A log with public domains is readable by anyone (a signed-out visitor reads its public
          // content, a public checkpoint among it); private content still needs the group's key.
          // While starting from checkpoints the authority is not pulled yet: the group key the boot
          // answer's lockbox gave is what opens a private bundle
          isReader: pk => this.can('read', { who: pk }) || this.#readingCheckpoints > 0 || this.session.domains.some(d => domainLabel(d) === 'public'),
          currentEpoch: group => {
            const g = group ?? defaultGroup()
            return g === undefined ? null : this.session.authority?.latest().registers.groups.get(g)?.currentEpoch ?? null
          },
          epochKey: (epoch, group) => {
            const g = group ?? defaultGroup()
            return g === undefined ? null : this.session.getGroupKey(g, epoch)?.key ?? null
          },
        },
      })
      content.attachSource('log', casMirrorContentSource([logContentMirror(hashes => this.session.host !== null
        ? this.session.requestContent(hashes)
        : options.host != null
          ? this.session.askable(hashes).then(names => options.host!.getContent(logId, names, { encodings: ['deflate-raw'] }))
          : Promise.resolve({ nodes: [], absent: [...hashes] }), logId)]))
      return content
    }
    // Directly once it is there: a caller may use its buffer again as soon as `put` returned
    const inStore = <T>(work: (store: ApplicationContent) => Promise<T>): Promise<T> => this.#contentMade === null ? this.#contentStore().then(work) : work(this.#contentMade)
    const publish = async (root: string): Promise<void> => {
      this.#unpublished.add(root)
      try {
        await this.session.publishContent([root])
        this.#unpublished.delete(root)
      } catch (error) {
        // Keep the durable local write and retry on sync. A concurrent sync
        // may already have published this root while the upload was pending.
        if (this.#closed || !this.#unpublished.has(root)) return
        const message = error instanceof Error ? error.message : String(error)
        if (this.#contentPublishError === message) return
        this.#contentPublishError = message
        this.#emitStatus()
        return
      }
      if (!this.#closed && !this.#unpublished.size && this.#contentPublishError !== null) {
        this.#contentPublishError = null
        this.#emitStatus()
      }
    }
    const visibilityFor = (name = ROOT_TOPIC): 'public' | 'private' => domainLabel(session.peerDomain(session.domainOf(name))) === 'public' ? 'public' : 'private'
    // A new device has no state yet that says where the content lies: that comes with the first sync
    const whenNamed = async <T>(ask: () => Promise<T>, signal?: AbortSignal): Promise<T> => {
      try { return await ask() } catch (error) {
        if ((error as { readonly code?: unknown } | null)?.code !== 'CONTENT_MISSING' || !(this.#needsBoot || this.#syncing !== null || this.#checkpointRun !== null)) throw error
        await (await import('./private-content.js')).unlessEnded(this.caughtUp(), [this.signal, ...signal === undefined ? [] : [signal]])
        return ask()
      }
    }
    this.content = {
      visibilityFor,
      put: async (input, putOptions) => {
        const { topic, ...given } = putOptions ?? {}, visibility = given.visibility ?? (topic === undefined ? 'private' : visibilityFor(topic))
        const label = topic === undefined || visibility === 'public' || given.group !== undefined ? undefined : domainLabel(session.peerDomain(session.domainOf(topic)))
        const resolved = { ...given, visibility, ...(label === undefined || label === 'public' || label === defaultGroup() ? {} : { group: label }) }
        const bytes = this.#contentMade === null && input instanceof Uint8Array ? input.slice() : input
        const ref = await inStore(store => store.put(bytes, resolved))
        if (putOptions?.publish === 'background') {
          void publish(rootOf(ref))
        } else {
          await publish(rootOf(ref))
        }
        return ref
      },
      get: async (target, getOptions) => {
        if (target && typeof target === 'object' && !('id' in target) && (target as { visibility?: unknown }).visibility === 'private' && typeof (target as { hash?: unknown }).hash === 'string') {
          // What a program of a private domain wrote: its states say where that lies for their readers
          const { hash } = target as { hash: string }
          const cut = (bytes: Uint8Array) => bytes.subarray(getOptions?.offset ?? 0, getOptions?.length === undefined ? undefined : (getOptions.offset ?? 0) + getOptions.length)
          const local = await readBlobDag(cas, hash, 'private').catch((error: unknown) => { throwHostFault(error); return null })
          if (local !== null) return cut(local)
          if (getOptions?.localOnly === true) return null
          await whenNamed(() => this.session.fetchContent([hash]), getOptions?.signal)
          const read = await readBlobDag(cas, hash, 'private')
          return read === null ? null : cut(read)
        }
        if (getOptions?.offset !== undefined || getOptions?.length !== undefined) {
          if (isPrivateContentReference(target)) throw new Error('CONTENT_RANGE_PUBLIC_ONLY')
          const offset = getOptions.offset ?? 0
          // Without `length`, to the end (at most `maxBytes`)
          const length = getOptions.length ?? getOptions.maxBytes ?? Number.MAX_SAFE_INTEGER
          try {
            return await whenNamed(() => this.session.readContentRange(rootOf(target), offset, length, getOptions.localOnly, typeof target === 'object'), getOptions.signal)
          } catch (error) {
            if (getOptions.localOnly && error instanceof Error && error.message.startsWith('CONTENT_MISSING:')) return null
            throw error
          }
        }
        const local = await inStore(store => store.get(target, { ...(getOptions ?? {}), localOnly: true }))
        if (local !== null || getOptions?.localOnly) return local
        // Fetch the content's nodes (and everything they link) from the log service, then read here;
        // a public blob's reference declares its size, so its progress has a total
        const total = typeof target === 'object' && target.profile === 'chronolog-blob-v2' ? target.bytes : undefined
        try {
          await whenNamed(() => this.session.fetchContent([rootOf(target)], undefined, { isPublic: typeof target === 'object', ...(total !== undefined ? { total } : {}) }), getOptions?.signal)
        } catch (error) {
          getOptions?.signal?.throwIfAborted()
          // The content store can have another source. A transport failure
          // is not evidence that the object is absent.
          const recovered = await inStore(store => store.get(target, getOptions ?? {})).catch((other: unknown) => {
            // What the log answered says more than that this device lacks the content
            throw other instanceof ContentBrokenError || (error instanceof Error && error.message.startsWith('CONTENT_MISSING:')) ? other : error
          })
          if (recovered !== null || (error instanceof Error && error.message.startsWith('CONTENT_MISSING:'))) return recovered
          throw error
        }
        return inStore(store => store.get(target, getOptions ?? {}))
      },
      // Whether the log holds it: its root node alone answers, never what the root links
      has: async target => {
        if (await inStore(store => store.has(target))) return true
        try {
          await whenNamed(() => this.session.fetchContent([rootOf(target)], undefined, { links: false, isPublic: typeof target === 'object' }))
        } catch (error) {
          if (!(error instanceof Error && error.message.startsWith('CONTENT_MISSING:'))) throw error
        }
        // A private manifest is read here to answer; a public blob's root is enough
        return isPrivateContentReference(target) ? inStore(store => store.has(target)) : (await cas.get(rootOf(target), 'public')) !== null
      },
      pin: target => inStore(store => store.pin(target)),
      unpin: target => inStore(store => store.unpin(target)),
      isPinned: target => inStore(store => store.isPinned(target)),
      get unpublished() {
        return publishCount()
      },
      store: () => this.#contentStore(),
    }
    const publishCount = () => this.#unpublished.size
    this.session.setPrivateContentBridge({
      get: async ref => {
        const target = ref as unknown as Parameters<LogContent['get']>[0]
        // Nothing a reference can be: the same on every device
        if (target === null || typeof target !== 'object' || !/^[0-9a-f]{64}$/u.test(String(rootOf(target)))) throw new ContentBrokenError(new Error('CONTENT_REFERENCE_INVALID'))
        return this.content.get(target)
      },
    })
    this.genesis = options.genesis
    this.identity = options.identity
    this.cas = cas
    this.#openOptions = options
    this.#sandbox = sandbox
    this.#intervalMs = options.syncIntervalMs ?? 2_000
    this.#writeTarget = options.writeTarget ?? 'log'
    this.#checkpointTrust = options.checkpoints?.trust ?? 'admins'
    this.#checkpointEvery = Math.max(0, Math.floor(options.checkpoints?.publishEvery ?? DEFAULT_CHECKPOINT_EVERY))
    this.#checkpointMinIntervalMs = options.checkpoints?.minIntervalMs ?? 0
    this.#firstQueries = options.firstQueries ?? []
    this.#checkpointQuietMs = Math.max(0, options.checkpoints?.quietMs ?? DEFAULT_CHECKPOINT_QUIET_MS)
    this.#checkpointServiceWaitMs = Math.max(0, options.checkpoints?.serviceWaitMs ?? DEFAULT_CHECKPOINT_SERVICE_WAIT_MS)
    this.#store = options.store
    this.#clock = options.now ?? Date.now
    this.#own = new OwnWrites({
      store: options.store,
      logId: options.genesis.logId,
      closed: () => this.#closed || this.session.closed,
      state: record => this.#ownState(record),
      rebase: (record, refused) => this.#rebase(record, refused),
    })
    // A replay can change a topic under the same last operation. Compare
    // immutable values as well as bindings and last writes, without hashing
    // a domain for listeners that only need invalidations.
    const observed = new Map<string, DomainRows>()
    const observe = (domain: string, changed?: Set<string>) => {
      const engine = session.getEngine(domain), previous = observed.get(domain)
      if (changed !== undefined) for (const name of previous === undefined ? engine.topics : engine.changedSince(previous)) changed.add(name)
      observed.set(domain, engine.rows())
    }
    for (const { domain } of this.session.domains) observe(domain)
    session.keepsBundles((domain, bytes) => this.#keepBundle(domain, bytes))
    session.makesPictures(async (domain, throughMs) => {
      const picture = domain === AUTHORITY_DOMAIN || this.#firstQueries.length === 0 ? null : (await session.exportCheckpoint(domain, { throughMs, firstQueries: this.#firstQueries }))?.picture ?? null
      return picture === null ? undefined : this.#putCheckpointPart(domain, encodePicture(picture), PICTURE_MEDIA_TYPE)
    })
    this.#unsubscribe = session.onChange((domains, source) => {
      const topics = new Set<string>()
      for (const d of domains) observe(d, topics)
      this.#idleStreak = 0
      // A write here, a link's facts, another tab's. A sync says itself what it brought: one that
      // folds a stopped domain again to the same place changes nothing
      if (this.#syncing === null) this.#waitStreak = 0
      this.#revision += 1
      // The revision hashes the whole state: only a listener that reads it pays for it
      const counter = this.#revision
      let revision: LogRevision | undefined
      const revisionAt = () => this.#revisionAt(counter)
      const change: LogChange = { kind: 'materialized', changedTopics: [...topics], source, get revision() { return (revision ??= revisionAt()) } }
      for (const l of this.#changeListeners) {
        try {
          l(change)
        } catch {
          // A listener's failure is its own
        }
      }
      this.#drafts?.then(drafts => { drafts.moved() }, () => undefined)
      for (const w of [...this.#settleWaiters.keys()]) w()
      for (const w of [...this.#foldWaiters.keys()]) w()
      // A write of this device the change refused (or accepted after all) is rebased or reported
      this.#own.schedule()
      // What became final of the authority may refuse a member this device already gave a key
      if (domains.includes(AUTHORITY_DOMAIN)) this.#lookAtKeys()
    })
    // Authority a link brought, and keys a link handed over, take effect here at once: no sync.
    // Whichever way either came, this device may owe somebody a key now
    const stopAuthority = session.onPeerFacts(event => {
      this.#entriesCame()
      if (event.domain !== AUTHORITY_DOMAIN || this.#closed) return
      // Also when something other than this session's own sync pulled it (`LogSession.syncWithHost`). A
      // join says it with its sync: said before, it opens the signal stream, whose catch-up the
      // join's sync would find under way and wait for before it starts its own
      if (event.source === 'peer' || (this.#syncing === null && this.#joining === 0)) this.#emitStatus()
      this.#lookAtKeys(event.source === 'peer', event.source === 'author' || event.copies.some(copy => session.isOwnEntry(event.domain, copy)))
    })
    const stopKeys = session.onPeerKeys(() => { this.#emitStatus(); this.#lookAtKeys() })
    session.renewChanges = () => this.#renewChanges()
    const stopGivenUp = session.onGivenUp(entries => { void this.#followGivenUp(entries).catch(() => undefined) })
    // A wrong root shows in the status at once, not at the next sync
    const stopChecked = session.onWrongRoot(() => { if (!this.#closed) this.#emitStatus() })
    const stopUnsaved = session.onUnsavedFold(() => { if (!this.#closed) this.#emitStatus() })
    // A fold that stops may be all that happens: no sync follows it on a page that is offline or quiet
    const stopInterrupted = session.onInterrupted(() => { if (!this.#closed) this.#emitStatus() })
    const stopChanges = this.#unsubscribe
    this.#unsubscribe = () => { stopChanges(); stopAuthority(); stopKeys(); stopGivenUp(); stopChecked(); stopUnsaved(); stopInterrupted() }
  }

  #contentStore(): Promise<ApplicationContent> {
    if (this.#contentMaking !== null) return this.#contentMaking
    if (this.#contentClosed) return Promise.reject(new Error('CONTENT_CLOSED'))
    const making = this.#makeContent().then(content => this.#contentMade = content)
    this.#contentMaking = making
    // Its code could not be loaded: the next use asks for it again
    making.catch(() => { if (this.#contentMaking === making) this.#contentMaking = null })
    return making
  }

  /** Open the application session: restore the device state, then boot and sync in the background. */
  static async open(options: OpenLogApplicationOptions): Promise<LogApplicationSession> {
    assertOpenLogApplicationOptions(options)
    const derive = captureLogDeriveOptions(options.derive)
    const cas = options.cas ?? new ContentAddressedStore({ store: options.store })
    // A reopened device's store holds the content of its earlier sessions, unlisted (opening does
    // not scan it): a read that faults on one node then reads its neighbours ahead from the store
    // too, so a query over a large state restarts per batch of nodes, not per node
    if (options.cas === undefined) cas.markPartial()
    // Beside those that follow, and nothing waits for it (`#meshed`)
    if (options.peers !== undefined) import('./log-peer-mesh.js').catch(() => undefined)
    // Loaded on open: the package's passive entries never pull in the reducer runtime.
    // bench/checks/page-size.check.ts counts these (`ON_OPEN`)
    const [, , { LogBuiltinHints: Hints }] = await Promise.all([
      import('@chronolog/materializer/reducer-host-local'),
      Promise.all([preloadMLDSA65(), preloadStateTree(), preloadRights()]),
      import('./log-builtin-hints.js'),
    ])
    const builtins = options.builtins ?? createBuiltinRuntime()
    // `reducer-host-local` (loaded above) registers the in-process endpoint a worker host falls back to
    if (options.processWorkers !== undefined) cas.setOffload(options.processWorkers.casOffload())
    const ownedReducerHost = options.reducerHost === undefined && options.processWorkers !== undefined
      ? (await import('@chronolog/materializer/reducer-host')).createWorkerReducerHost({ processWorkers: options.processWorkers })
      : null
    const reducerHost = options.reducerHost ?? ownedReducerHost ?? await resolveDefaultReducerHost()
    // The one worker pool also runs compute tasks (signature checks of a catch-up) where it has workers
    const computePool = isComputeRunner(reducerHost) && reducerHost.cap > 0 ? reducerHost : null
    const sandbox = reducerHost.sandbox({ builtins, loadSqliteBuiltin: instantiateSqliteBuiltin })
    let hints: LogBuiltinHints | null = null
    const prefetchReporter: { report?: (error: unknown) => void } = {}
    const idle = options.idlePrefetch
    const idlePrefetch = options.prefetch === false || idle === false ? false : {
      ...idle,
      onError(error: unknown) {
        prefetchReporter.report?.(error)
        idle?.onError?.(error)
      },
    }
    const session = await LogSession.open({
      onBindings: () => hints?.bindingsChanged(),
      logId: options.genesis.logId,
      // Checked against the log id: the authority starts from it before any boot, so a device that
      // cannot reach the service knows the log's owners and links its readers (`peers`)
      genesis: options.genesis,
      ...(options.begins !== undefined ? { begins: options.begins } : {}),
      identity: options.identity,
      ...(options.orderingKey !== undefined ? { orderingKey: options.orderingKey } : {}),
      ...(options.gatherMs !== undefined ? { gatherMs: options.gatherMs } : {}),
      ...(options.validates !== undefined ? { validates: options.validates } : {}),
      ...(options.tagsFrom !== undefined ? { tagsFrom: options.tagsFrom } : {}),
      ...(options.engine !== undefined ? { engine: options.engine } : {}),
      ...(options.host !== undefined ? { host: options.host } : {}),
      modules: { cas, sandbox, ...(derive !== undefined ? { derive } : {}) },
      store: options.store,
      ...(options.signing !== undefined ? { signing: options.signing } : {}),
      // Working sets can be enabled independently of speculative builtin downloads.
      ...(options.residentTopics && { residentTopics: options.residentTopics }),
      ...(options.topicAffinity !== undefined ? { topicAffinity: options.topicAffinity } : {}),
      idlePrefetch,
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(computePool !== null ? { computePool } : {}),
      // Finality asks the session's registry first; opted out of the process default, an empty one
      // of its own (the standard verifier jets still answer, from the finality runtime's registry)
      ...(options.finalityJets !== undefined ? { finalityJets: options.finalityJets } : {}),
    })
    if (options.lockboxes !== undefined) await session.ingestPeerLockboxes(options.lockboxes)
    const app = new LogApplicationSession(session, options, cas, sandbox, ownedReducerHost)
    prefetchReporter.report = error => {
      const message = error instanceof Error ? error.message : String(error)
      if (app.#closed || app.#lastPrefetchError === message) return
      app.#lastPrefetchError = message
      app.#emitStatus()
    }
    app.builtins = builtins
    // Before it asks for anything: a call that nobody watches waits as long as the connection lets it
    await app.#chooseHosts()
    // It may be about to join: what that takes comes beside the rest
    if (options.host != null && session.authority?.latest().registers.wrapKeys.has(session.identity.id) !== true) void import('./log-entrance.js').catch(() => undefined)
    hints = app.#hints = new Hints({
      logId: options.genesis.logId, session, builtins, cas, store: options.store, now: options.now ?? Date.now,
      ...(options.prefetch !== undefined ? { prefetch: options.prefetch } : {}),
    })
    await hints.open()
    // Writes earlier sessions left unsettled are followed again: a refusal while closed is reported now
    await Promise.all([app.#own.load(), app.#loadPending()])
    void app.#takeUpDrafts().catch(() => undefined)
    // Before any pull or link: an empty domain starts from its checkpoint
    app.#holdEmptyDomains()
    app.#watchPeerCheckpoints()
    // Restored state is readable at once; the host catches it up in the background
    if (app.#intervalMs > 0) app.#visibilityDocument?.addEventListener('visibilitychange', app.#visibilityChanged)
    if (options.deferSync !== true) app.#kick(0)
    app.session.tagRelay = app.#tagRelay
    app.session.claimPeers = {
      online: () => app.#signalEngine !== null
        ? (app.#signalEngine.presence.active ? new Set(app.#signalEngine.presence.online().map(e => e.device)) : null)
        : (app.#pendingPresenceStart ? new Set() : null),
      ask: ask => { void app.#loadSignals().then(s => s.sendReserved(LOG_CLAIMS_TOPIC, ask, CLAIMS_ASKED_TTL_MS)).catch(() => undefined) },
    }
    app.#detachAsk = app.session.onAsk(() => { if (!app.#closed) app.#scheduleVoteDue() })
    app.session.onClaimed(() => { if (!app.#closed) app.#publicationDue() })
    if (app.#intervalMs > 0) app.#detachSequence = app.session.onSequence((domain, why) => {
      app.#giveCertificate(domain)
      if (why === 'content' && !app.#closed) app.#scheduleVoteDue()
      if (!app.#closed && app.session.offersDue()) app.#moved()
    })
    // A host that pushes keeps a stream open: notices of new facts replace the sync timer
    if (app.session.canWatchSignals && app.#intervalMs > 0) {
      app.#changeWatch = true
      app.#startSignalLoop()
    }
    if (options.peers !== undefined) app.#withPeers(options.peers)
    // A page that loses its connection later can still store content. Nothing waits for this
    contentCode().catch(() => undefined)
    return app
  }

  // ── The peer mesh (`peers` option) ──

  /** Of a session with peers: null without them. */
  #peersOptions: LogPeersOptions | null = null
  /** It comes in a file of its own, for which nothing waits as the session opens. */
  #mesh: LogPeerMesh | null = null
  #meshComing: Promise<LogPeerMesh> | null = null
  readonly #peerListeners = new Set<(peers: readonly LogPeerInfo[]) => void>()
  #peersApi: LogPeersApi | null = null
  #ice: LogPeersIce | undefined

  /** The ICE configuration for the next dial (a provider is asked each time). */
  async #iceConfiguration(): Promise<RTCConfiguration | undefined> {
    const ice = this.#ice
    if (ice === undefined) return undefined
    const configuration = typeof ice === 'function' ? await ice() : ice
    if (configuration === null || typeof configuration !== 'object') throw Object.assign(new Error('LOG_PEERS_ICE_INVALID'), { code: 'LOG_PEERS_ICE_INVALID' })
    return configuration
  }

  /** The ICE configuration that was asked for before there was a dial: one dial takes it, soon and under the same `ice`. */
  #iceAhead: { readonly ice: LogPeersIce | undefined; readonly untilMs: number; readonly configuration: Promise<RTCConfiguration | undefined> } | null = null

  async #iceForDial(): Promise<RTCConfiguration | undefined> {
    const ahead = this.#iceAhead
    this.#iceAhead = null
    if (ahead !== null && ahead.ice === this.#ice && performance.now() < ahead.untilMs) {
      try { return await ahead.configuration } catch { /* The dial asks itself */ }
    }
    return this.#iceConfiguration()
  }

  /** Once presence shows somebody whom this device may link, what the first dial needs is fetched beside finding out whom to dial. Who is alone fetches none of it. */
  #prepareFirstDial(signals: LogSignals): void {
    const { presence } = signals
    const prepare = (): void => {
      if (this.#closed || this.#paused || !signals.canSend || !presence.members().some(m => m.online && m.device !== this.id && this.canPeerLink(m.device))) return
      off()
      void import('./log-rtc.js').catch(() => undefined)
      const configuration = this.#iceConfiguration()
      configuration.catch(() => undefined)
      this.#iceAhead = { ice: this.#ice, untilMs: performance.now() + ICE_AHEAD_MS, configuration }
    }
    const off = presence.onChange(prepare)
    prepare()
  }

  #withPeers(options: LogPeersOptions): void {
    this.#peersOptions = options
    this.#ice = options.ice
    // Asked for again whenever the authority changes, if it didn't come
    this.#meshed().catch(() => undefined)
  }

  #meshed(): Promise<LogPeerMesh> {
    const options = this.#peersOptions
    if (options === null) return Promise.reject(Object.assign(new Error('LOG_PEERS_DISABLED'), { code: 'LOG_PEERS_DISABLED' }))
    return this.#meshComing ??= Promise.all([import('./log-peer-mesh.js'), this.#loadSignals()])
      .then(([{ LogPeerMesh: Mesh }, signals]) => this.#startMesh(Mesh, options, signals))
      .catch((error: unknown) => { this.#meshComing = null; throw error })
  }

  #startMesh(Mesh: typeof LogPeerMesh, options: LogPeersOptions, signals: LogSignals): LogPeerMesh {
    if (this.#closed) throw Object.assign(new Error('LOG_PEERS_CLOSED'), { code: 'LOG_PEERS_CLOSED' })
    void import('./log-rtc.js').catch(() => undefined)
    void this.#iceConfiguration().catch(() => undefined)
    const app = this, mesh = this.#mesh = new Mesh({
      id: this.id,
      session: this.session,
      signals,
      lifetime: this.signal,
      now: this.#openOptions.now ?? Date.now,
      isReader: device => app.canPeerLink(device),
      linkValidUntil: device => app.#peerLinkUntil(device),
      peerMayRead: (device, domain) => {
        const spec = app.session.peerDomain(domain)
        if (spec === undefined) return false
        return domainLabel(spec) === 'public'
          ? app.canPeerLink(device)
          : app.can('read', { who: device }) && (app.holdsGroup(domainLabel(spec), device) || app.session.votesOnDomain(domain, device))
      },
      peerReads: (device, domain) => {
        const label = domainLabel(app.session.peerDomain(domain))
        return label !== undefined && app.can('read', { who: device }) && app.holdsGroup(label, device)
      },
      selfReads: domain => app.#takes(domain) && !app.session.heldForCheckpoint(domain),
      connect: async (peer, peerSession, signal, initialPeerNonce) => {
        const [{ connectLogPeer, connectWorkerLogPeer }, configuration] = await Promise.all([
          import('./log-rtc.js'),
          app.#iceForDial(),
        ])
        const common = {
          peer, peerSession, signal,
          ...(initialPeerNonce !== undefined ? { initialPeerNonce } : {}),
          ...(configuration !== undefined ? { configuration } : {}),
          ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        }
        if (options.endpoint !== undefined) return connectWorkerLogPeer(app, options.endpoint, common)
        return connectLogPeer(app, { ...common, ...(options.createPeerConnection !== undefined ? { createPeerConnection: options.createPeerConnection } : {}) })
      },
    }, options)
    // `status.links` follows the links
    let links = 0
    mesh.onChange(peers => {
      for (const listener of this.#peerListeners) {
        try { listener(peers) } catch { /* A listener's failure is its own */ }
      }
      if (peers.length === links || this.#closed) return
      links = peers.length
      this.#emitStatus()
    })
    if (this.#paused) void mesh.pause()
    this.#prepareFirstDial(signals)
    return mesh
  }

  /**
   * The peer mesh (`peers` option): the members this device links directly, and the links
   * themselves (`connection(peer)` for `app:*` streams and media; `connect(peer)` asks for a link
   * beside the neighbourhood, as a call does). Facts and signals ride the links on their own.
   */
  get peers(): LogPeersApi {
    if (this.#peersApi !== null) return this.#peersApi
    const app = this
    return this.#peersApi = {
      get enabled() { return app.#peersOptions !== null },
      list: () => app.#mesh?.list() ?? [],
      onChange: listener => { app.#peerListeners.add(listener); return () => { app.#peerListeners.delete(listener) } },
      connection: (peer, session) => app.#mesh?.connection(principalOf(peer), session),
      connect: async (peer, options) => (await app.#meshed()).connect(principalOf(peer), options),
      attach: async (connection, options) => {
        if (app.#peersOptions === null) app.#withPeers({})
        return (await app.#meshed()).attach(connection, options)
      },
      settled: async () => { if (app.#peersOptions !== null) await (await app.#meshed()).settled() },
      diagnostics: () => app.#mesh?.diagnostics() ?? { dials: 0, answered: 0, failed: 0 },
      setIce: ice => {
        if (app.#peersOptions === null) throw Object.assign(new Error('LOG_PEERS_DISABLED'), { code: 'LOG_PEERS_DISABLED' })
        app.#ice = ice
      },
    }
  }

  /** The standard finality verifier jets this session's decisions use (`LogSession.finalityJetDiagnostics`). */
  finalityJetDiagnostics(): ReturnType<VerifierJetRegistry['diagnostics']> | null {
    return this.session.finalityJetDiagnostics()
  }

  get logId(): string {
    return this.genesis.logId
  }

  get publicKeyHex(): KeyHex {
    return this.identity.publicKeyHex
  }

  /** The id of this device's key: how the log, and everybody on it, names it. */
  get id(): PrincipalId {
    return this.identity.id
  }

  /** The application's id: its log's. */
  get applicationId(): string {
    return this.genesis.logId
  }

  /** The current state's revision. */
  get revision(): LogRevision {
    return this.#revisionAt(this.#revision)
  }

  #revisionAt(counter: number): LogRevision {
    const stateRoot = this.session.computeStateRoot()
    return {
      digest: `${this.logId.slice(0, 16)}:${stateRoot.slice(0, 16)}:${counter}`,
      stateRoot,
      evidence: readEvidenceDigest(this.session.readEvidenceAll()),
    }
  }

  /**
   * One coherent, immutable snapshot: topic states, queries, and capability checks stay pinned to this cut. It shows what is here now, and lacks the topics of
   * a domain that is still coming (`status.arriving`), except where `topics` names one of them: then it waits for that domain.
   */
  async readView({ topics = [] }: ReadViewOptions = {}): Promise<LogReadView> {
    await this.session.arrived(topics.flatMap(topic => this.session.readDomainOf(topic) ?? []))
    await this.session.flushDeferredFolds()
    const snapshot = this.session.captureSnapshot()
    return this.#viewOf(snapshot, {
      digest: `${this.logId.slice(0, 16)}:${snapshot.stateRoot.slice(0, 16)}:${this.#revision}`,
      stateRoot: snapshot.stateRoot,
      evidence: readEvidenceDigest([...snapshot.domains.values()].map(d => d.evidence)),
    })
  }

  /**
   * The application as it stood at a past moment (`LogSession.snapshotAt`): just after a write
   * (`{ factId }`) in this device's fold order, or at a time (`{ atMs }`). Built from the nearest
   * fold this device kept, its checkpoint or genesis, with the answers it recorded and the claims
   * it trusts: it never runs a guest step, and a step it cannot answer shows as pending
   * (`at.pending`). `cost` counts what it reused and folded again. Refuses with
   * `TIME_TRAVEL_UNKNOWN_FACT`, `TIME_TRAVEL_BEFORE_HISTORY` or `TIME_TRAVEL_NO_ACCESS`.
   */
  async readViewAt(target: LogMomentTarget): Promise<LogMomentView> {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    const { snapshot, at, cost } = await this.session.snapshotAt(target)
    const view = this.#viewOf(snapshot, {
      digest: `${this.logId.slice(0, 16)}:${snapshot.stateRoot.slice(0, 16)}:at:${at.authorTimeMs}`,
      stateRoot: snapshot.stateRoot,
      evidence: readEvidenceDigest([...snapshot.domains.values()].map(d => d.evidence)),
    }, at.authorTimeMs)
    return Object.assign(view, { at, cost })
  }

  #viewOf(snapshot: LogSessionSnapshot, revision: LogRevision, atMs?: number): LogReadView {
    const open = { released: false }
    let events: readonly LogEvent[] | null = null
    const eventsOf = (): readonly LogEvent[] => (events ??= foldedEvents([...snapshot.domains.keys()].flatMap(d => this.session.foldedCommands(snapshot, d))))
    return Object.assign(this.#placeView(snapshot, revision, {
      cas: this.cas, query: (topic, input) => this.session.queryAtSnapshot(snapshot, topic, input), needOf: (topic, command) => this.session.needAtSnapshot(snapshot, topic, command),
      finalThroughMs: domain => snapshot.domains.get(domain)?.evidence.ordering.finalThroughMs ?? null, atMs,
    }, open), {
      evidenceForDomain: (name = ROOT_TOPIC): DomainReadEvidence | undefined => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        return snapshot.domains.get(this.session.domainOf(name))?.evidence
      },
      readEvents: ({ topics: wanted, cursor, limit = 100 }: LogReadEventsOptions = {}): Promise<LogEvents> => {
        if (open.released) return Promise.reject(new Error('READ_VIEW_RELEASED'))
        const all = eventsOf()
        const max = Math.max(1, Math.min(1000, Math.floor(limit)))
        const from = cursor === undefined ? 0 : Number(cursor)
        if (!Number.isSafeInteger(from) || from < 0 || from > all.length || (cursor !== undefined && String(from) !== cursor)) {
          return Promise.reject(Object.assign(new Error('EVENTS_CURSOR_INVALID'), { code: 'EVENTS_CURSOR_INVALID' }))
        }
        const keep = wanted === undefined || wanted.length === 0 ? null : new Set(wanted)
        const page: LogEvent[] = []
        let at = from
        for (; at < all.length && page.length < max; at++) if (keep === null || keep.has(all[at]!.topic)) page.push(all[at]!)
        // Skip to the next match, so `hasMore` says whether one is left
        while (at < all.length && keep !== null && !keep.has(all[at]!.topic)) at++
        const hasMore = at < all.length
        return Promise.resolve({ revision, events: page, hasMore, cursor: hasMore ? String(at) : null })
      },
    })
  }

  /** `atMs`: the moment of the log's authority that the snapshot goes by, if that isn't the newest. */
  #placeView(snapshot: StateSnapshot, revision: LogRevision, { cas, query, needOf, finalThroughMs, atMs = Number.MAX_SAFE_INTEGER }: {
    readonly cas: ContentAddressedStore
    readonly query: (topic: string, input: unknown) => Promise<unknown>
    readonly needOf: (topic: string, command: string) => Promise<string | null>
    readonly finalThroughMs: (domain: string) => number | null
    readonly atMs?: number | undefined
  }, open = { released: false }): LogPlaceView {
    let topics: readonly string[] | null = null
    const self = this.id, { whoMay } = snapshot
    /** What the domain of a topic was, where the topic was there. */
    const domainAt = (topic: string) => domainWith(topic, d => snapshot.domains.get(d)?.states.has(topic) === true)
    const capturedAt = (topic: string) => snapshot.domains.get(domainAt(topic) ?? '')
    const view: LogPlaceView = {
      applicationId: this.applicationId,
      revision,
      stateRoot: snapshot.stateRoot,
      authorityRoot: snapshot.authorityRoot,
      bindingsRoot: snapshot.bindingsRoot,
      get topics() { return topics ??= Object.freeze([...new Set([...snapshot.domains.values()].flatMap(d => [...d.states.keys()]))].sort()) },
      topic: <T>(name: string) => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        return capturedAt(name)?.states.get(name) as T | undefined
      },
      query: async <T = unknown>(topic: string, input: unknown = null): Promise<T> => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        if (capturedAt(topic) === undefined) throw unknownTopic(topic)
        return (await query(topic, input)) as T
      },
      queryMany: async (requests: readonly LogReadViewQuery[]): Promise<readonly LogReadViewQueryResult[]> => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        if (requests.length > MAX_READ_VIEW_QUERY_MANY) {
          throw Object.assign(new Error('QUERY_MANY_LIMIT'), { code: 'QUERY_MANY_LIMIT' })
        }
        return Promise.all(requests.map(async ({ topic, input = null }): Promise<LogReadViewQueryResult> => {
          try {
            if (capturedAt(topic) === undefined) throw unknownTopic(topic)
            const value = await query(topic, input)
            return { ok: true, value }
          } catch (err) {
            const code = typeof (err as { code?: unknown } | null)?.code === 'string'
              ? (err as { code: string }).code
              : 'READ_VIEW_QUERY_ERROR'
            const message = err instanceof Error ? err.message : String(err), { lacks } = errorDetails(err)
            return { ok: false, code, message, ...(lacks === undefined ? {} : { lacks }) }
          }
        }))
      },
      sqlJoin: async <T = Record<string, unknown>>(sources: SqlJoinSources, sql: string, params: readonly JsonValue[] = []): Promise<SqlJoinResult<T>> => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        const { executeReadOnlySqlJoin, SqlJoinCache } = await import('./sql-join.js')
        if (open.released || this.#closed) throw new Error('READ_VIEW_RELEASED')
        return executeReadOnlySqlJoin<T>(
          cas,
          snapshot,
          topic => domainAt(topic) ?? this.session.domainOf(topic),
          d => domainLabel(this.session.peerDomain(d)!) === 'public' ? 'public' : 'private',
          sources,
          sql,
          params,
          this.#sqlJoinCache ??= new SqlJoinCache(),
        )
      },
      topicLastOpId: (topic: string): string | null => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        const here = capturedAt(topic)
        if (here === undefined) throw unknownTopic(topic)
        return here.foldHeads.topics.get(topic) ?? null
      },
      topicSource: (topic: string): ReadTopicSource | null => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        const domain = domainAt(topic), here = domain === undefined ? undefined : snapshot.domains.get(domain)
        if (here === undefined) return null
        return {
          domain: domain!,
          root: here.stateRoot,
          throughMs: finalThroughMs(domain!),
          program: here.programOf(topic)?.hash ?? null,
          stateRoot: here.topicRoots.get(topic) ?? null,
          lastOpId: here.foldHeads.topics.get(topic) ?? null,
        }
      },
      can: (word: string, asking?: AskingRight): boolean => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        const asked = askedRight(asking, self)
        return whoMay === undefined ? mayWithout(true, word) : mayBy(whoMay, word, asked)
      },
      needOf: async (topic: string, command: string): Promise<string | null> => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        if (capturedAt(topic) === undefined) throw unknownTopic(topic)
        return needOf(topic, command)
      },
      release: () => { open.released = true },
    }
    const at = this.session.authority?.atTime(atMs)
    if (whoMay !== undefined && at !== undefined) rightsBehind.set(view, { whoMay, at })
    return view
  }

  // --- reads ---

  /** A topic's current state (settled order, then this device's and peers' pending writes). */
  topic<T = unknown>(name: string): T | undefined {
    return structuredClone(this.session.getEngine(this.session.readDomainOf(name) ?? name).getTopicState(name)) as T | undefined
  }

  /** What `topic`'s newest commands returned as their `result`, oldest first (`LogSession.results`). */
  results<T = unknown>(topic: string, options: { readonly limit?: number } = {}): Promise<readonly WriteResult<T>[]> {
    return this.session.results(topic, options) as Promise<readonly WriteResult<T>[]>
  }

  /** The fact id of `topic`'s last accepted write in the current state (`null`: none yet), for `LogSubmission.expects`. */
  topicLastOpId(topic: string): string | null {
    if (!this.session.hasTopic(topic)) throw unknownTopic(topic)
    return this.session.topicLastOp(topic)
  }

  /** Whether `topic` is bound or present in this log's current state. */
  hasTopic(topic: string): boolean {
    return this.session.hasTopic(topic)
  }

  /** Ask a topic's program (`query(state, input, ctx)`). */
  /** What this session paid since it opened (`LogSession.costs`, docs/LAZY_REPLICAS.md). */
  costs(): ReturnType<LogSession['costs']> {
    return this.session.costs()
  }

  /**
   * Fetch content this page will likely need while the session is idle, at the lowest priority and
   * within its budget (`LogSession.prefetch`, docs/LAZY_MEMORY.md#idle-prefetch): references, or a
   * topic's next resumes and latest content. Only what the device holds changes.
   */
  prefetch(target: readonly string[] | { readonly topic: string }, options?: { readonly priority?: 'idle' | 'explicit' | 'active' }): IdleHandle {
    return this.session.prefetch(target, options)
  }

  /**
   * Pre-spawn the session's WASI run-lane Worker (when configured via `derive.runLane`) without
   * running a command or acquiring a domain lock. Returns `true` when a warmable run lane was warmed.
   */
  async warmCompute(): Promise<boolean> {
    const lane = this.#openOptions.derive?.runLane as { warm?(): Promise<void> | void } | undefined
    if (typeof lane?.warm !== 'function') return false
    await lane.warm()
    return true
  }

  /**
   * Prefetch a WASI derivation descriptor's minimal cold-start set (program closure + image root
   * + `/pkg/*` root manifests + optional VFS drive directory index) while idle.
   */
  prefetchWasiDescriptor(target: Parameters<LogSession['prefetchWasiDescriptor']>[0]): IdleHandle {
    return this.session.prefetchWasiDescriptor(target)
  }

  /**
   * Hear how far each cold content read is: `{ ref, received, total?, done }` (`ContentProgress`),
   * for "Downloading 12 MB of 40 MB" while a package or blob streams in. `total` only when known.
   * Throttled; display only (`LogSession.onContentProgress`). Returns the unsubscribe.
   */
  onContentProgress(listener: (progress: ContentProgress) => void): () => void {
    return this.session.onContentProgress(listener)
  }

  /**
   * How the derivation answers behind a result were obtained: for one fact (`{ factId }`, a badge
   * on what it folded to: `LogSession.factAttestation`, null when this session did not fold it), or
   * counted over a topic, a domain or the whole log (`LogSession.attestation`).
   */
  attestation(target: { readonly factId: string }): FactAttestation | null
  attestation(target?: string | { readonly topic?: string; readonly domain?: string }): DerivationAttestation
  attestation(target?: string | { readonly topic?: string; readonly domain?: string; readonly factId?: string }): DerivationAttestation | FactAttestation | null {
    if (typeof target === 'object' && target.factId !== undefined) return this.session.factAttestation(target.factId)
    if (typeof target === 'string') return this.session.attestation({ topic: target })
    return this.session.attestation(target === undefined ? {} : { ...(target.topic === undefined ? {} : { topic: target.topic }), ...(target.domain === undefined ? {} : { domain: target.domain }) })
  }

  /** Claims this session found contradicted (`LogSession.derivationEvidence`), oldest first. */
  get derivationEvidence(): LogSession['derivationEvidence'] {
    return this.session.derivationEvidence
  }

  /**
   * Previews writes carry (`LogSubmission.preview`): `list(topic, { author })`, the `latest` one,
   * and `read(preview)` for its bytes, fetched alone and only then. Call `read` when the preview
   * shows (a visible summary); a hidden one costs nothing.
   */
  readonly previews = {
    list: (topic: string, options: { readonly author?: string } = {}): readonly LogPreview[] =>
      this.session.previews({ topic, ...(options.author !== undefined ? { authorHex: options.author } : {}) }),
    latest: (topic: string, options: { readonly author?: string } = {}): LogPreview | null =>
      this.previews.list(topic, options).at(-1) ?? null,
    read: (preview: PreviewAttachment): Promise<Uint8Array | null> => this.session.readPreview(preview),
  }

  /**
   * What the user needs now (`LogSession.demand`): `demand.observe({ topic })` while a window shows
   * it, `lease.act()` while the user interacts (steps waiting for a claim run now), `release()` when
   * it closes, and `demand.verify({ topic })` for the user's Verify.
   */
  get demand(): LogSession['demand'] {
    return this.session.demand
  }

  /** Per-topic interest groups for fast peer exchange and sparing background sync. */
  get interests(): LogTopicInterestsApi {
    return this.session.interests
  }

  /** The one domain of a write. A topic that isn't there needs a command in the write that introduces it, unless this device hasn't read the log's rules: the write waits for them. */
  #domainOfWrite(updates: readonly LogTopicUpdate[]): string {
    if (updates.length === 0) throw Object.assign(new Error('SUBMIT_EMPTY'), { code: 'SUBMIT_EMPTY' })
    const introduced = new Set(updates.filter(u => u.command === SET_REDUCER).map(u => u.topic)), topics = updates.map(u => u.topic), domain = this.session.domainOfAll(topics)
    const unknown = !this.session.readRules ? undefined : topics.find(topic => !introduced.has(topic) && !this.session.hasTopic(topic))
    if (unknown !== undefined) {
      const code = this.session.readDomainOf(unknown) === undefined ? 'UNKNOWN_TOPIC' : 'TOPIC_IN_DOMAIN'
      throw Object.assign(new Error(code === 'UNKNOWN_TOPIC' ? `UNKNOWN_TOPIC:${unknown}` : `TOPIC_IN_DOMAIN:${unknown}:${domain}`), { code })
    }
    return domain
  }

  async query<T = unknown>(topic: string, input: unknown): Promise<T> {
    if (this.session.readDomainOf(topic) === undefined) throw unknownTopic(topic)
    return (await this.session.query(topic, input)) as T
  }

  /** Ask a topic's program if the topic exists and is queryable, returning `undefined` otherwise. */
  async queryOptional<T = unknown>(topic: string, input: unknown = null): Promise<T | undefined> {
    if (!this.session.hasTopic(topic)) return undefined
    try {
      return (await this.session.query(topic, input)) as T
    } catch (error) {
      const code = (error as { readonly code?: unknown } | null)?.code
      if (code === 'UNKNOWN_TOPIC' || code === 'SESSION_TOPIC_NOT_QUERYABLE') return undefined
      throw error
    }
  }

  /** Branch hash and Merkle proof for `prefix` and everything below it (`LogSession.proveBranch`). */
  proveBranch(...args: Parameters<LogSession['proveBranch']>): ReturnType<LogSession['proveBranch']> {
    return this.session.proveBranch(...args)
  }

  /** Who checks the laws that are asked at a place, and how many of them may lie (`LogSession.lawPolicy`). */
  lawPolicy(at?: Place): ReturnType<LogSession['lawPolicy']> { return this.session.lawPolicy(at) }
  /** The `ShownRecord` for `(program, law)`, or null if never shown (`LogSession.shownLaw`). */
  shownLaw(program: string, law: string): ReturnType<LogSession['shownLaw']> { return this.session.shownLaw(program, law) }
  /** Whether `program` is currently shown to keep `law` (`LogSession.isLawShown`). */
  isLawShown(program: string, law: string): boolean { return this.session.isLawShown(program, law) }
  /** Enumerate authority `shown` law rows (`LogSession.shownLaws`). */
  shownLaws(...args: Parameters<LogSession['shownLaws']>): ReturnType<LogSession['shownLaws']> { return this.session.shownLaws(...args) }
  /** Enumerate phase-1 anti-copying law commitments (`LogSession.lawCommits`). */
  lawCommits(...args: Parameters<LogSession['lawCommits']>): ReturnType<LogSession['lawCommits']> { return this.session.lawCommits(...args) }
  /** Compute binding program identity `(program, bound)` before binding (`LogSession.programToBind`). */
  programToBind(...args: Parameters<LogSession['programToBind']>): ReturnType<LogSession['programToBind']> { return this.session.programToBind(...args) }
  /** Set or clear enrolled law checkers and liar bound `L` (`LogSession.setLawPolicy`). */
  setLawPolicy(...args: Parameters<LogSession['setLawPolicy']>): ReturnType<LogSession['setLawPolicy']> { return this.session.setLawPolicy(...args) }
  /** Phase-1 anti-copying commitment by an enrolled checker (`LogSession.commitLawCheck`). */
  commitLawCheck(...args: Parameters<LogSession['commitLawCheck']>): ReturnType<LogSession['commitLawCheck']> { return this.session.commitLawCheck(...args) }
  /** Unified letting-in call for apps, contracts, and lemmas (`LogSession.showLaw`). */
  showLaw(...args: Parameters<LogSession['showLaw']>): ReturnType<LogSession['showLaw']> { return this.session.showLaw(...args) }
  /** Permanently convict `(program, law)` (`LogSession.convictLaw`). */
  convictLaw(...args: Parameters<LogSession['convictLaw']>): ReturnType<LogSession['convictLaw']> { return this.session.convictLaw(...args) }

  /**
   * Called on each change of the application's state; with `topics`, only on changes that touch
   * one of them (a feed sharing a domain with other traffic wakes for its own topics alone).
   */
  onChange(listener: (change: LogChange) => void, options: { readonly topics?: readonly string[] } = {}): () => void {
    const topics = options.topics === undefined || options.topics.length === 0 ? null : new Set(options.topics)
    const call = topics === null ? listener : (change: LogChange) => { if (change.changedTopics.some(t => topics.has(t))) listener(change) }
    this.#changeListeners.add(call)
    return () => this.#changeListeners.delete(call)
  }

  // --- writes ---

  /** Submissions in flight by operation id: a second submit of one (a double click, a retry) joins the first. */
  readonly #submitting = new Map<string, Promise<LogOperation | LogAnswer>>()
  /** When the last simulations ran, by operation id: `submit` with that id makes the write of it. */
  readonly #simulated = new Map<string, number>()

  /**
   * One atomic write of one or more topic updates (all in one domain). With `operationId`, the
   * write happens once on this device however often it is submitted, concurrently or later.
   */
  submit(submission: LogAsking): Promise<LogOperation | LogAnswer>
  submit(submission: LogSubmission): Promise<LogOperation>
  submit(submission: LogSubmission | LogAsking): Promise<LogOperation | LogAnswer> {
    // Dated by this device's clock, not at a time the caller asked for: refused as late (it reached
    // the signers after its window), it is written again
    const datedByClock = submission.authorTimeMs === undefined
    let request: EntryRequest | undefined
    try { request = this.#requestOf(submission) } catch (error) { return Promise.reject(error instanceof Error ? error : new Error(String(error))) }
    if (request === undefined) return this.#submit(submission, datedByClock)
    const operationId = request.id
    const inFlight = this.#submitting.get(operationId)
    if (inFlight !== undefined) return inFlight
    const run = this.#submit(submission, datedByClock, request, this.#simulated.get(operationId))
      .catch(error => { throw operationError(error, operationId, 'submit') })
      .finally(() => this.#submitting.delete(operationId))
    this.#submitting.set(operationId, run)
    return run
  }

  /** The request that a submission names, or undefined: then the write gets an id of its own. */
  #requestOf({ operationId, once }: Pick<LogSubmission, 'operationId' | 'once'>): EntryRequest | undefined {
    if (once === undefined) return operationId === undefined ? undefined : { id: operationId }
    if (operationId !== undefined || typeof once.name !== 'string' || once.name.length === 0 || (once.ends !== null && !(Number.isSafeInteger(once.ends) && once.ends >= 0))) {
      throw Object.assign(new Error('ONCE_INVALID'), { code: 'ONCE_INVALID' })
    }
    return this.session.requestNamed(once.name, once.ends)
  }

  /** Whether this write is refused for good, so that the same request is free again: nobody counts it, unless an earlier entry did. */
  #free({ domain, factId, ...record }: StoredOperation): boolean {
    const now = this.#outcomes({ ...record, domain, factId })
    return now?.outcome === 'rejected' && now.rejectionCode?.startsWith('operation:counted') !== true && this.session.factStatus(domain, factId) === 'final'
  }

  async #submit(submission: LogSubmission | LogAsking, datedByClock: boolean, request?: EntryRequest, ranAtMs?: number): Promise<LogOperation | LogAnswer> {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    submission.signal?.throwIfAborted()
    const operationId = request?.id
    if (operationId !== undefined) {
      if (!OPERATION_ID.test(operationId)) throw Object.assign(new Error('OPERATION_ID_INVALID'), { code: 'OPERATION_ID_INVALID' })
      const existing = await this.operations.get(operationId)
      if (existing !== null && !(submission.once !== undefined && this.#free(this.#operations.get(operationId)!))) return existing
      // Stored, but its record not (the page closed between the two): the same request, not a second one
      // It is asked for again: what was said of the earlier one is over
      if (existing !== null) await this.#own.acknowledge(operationId)
      const lost = existing !== null ? null : await this.session.ownEntryFor(operationId)
      if (lost !== null) return this.#recoverOperation(operationId, lost, submission)
    }
    const [first, ...rest] = submission.updates
    if (first === undefined) throw new Error('SUBMIT_EMPTY')
    const onLateRefusal = submission.onLateRefusal ?? 'report'
    if (onLateRefusal !== 'report' && onLateRefusal !== 'rebase') throw Object.assign(new Error('ON_LATE_REFUSAL_INVALID'), { code: 'ON_LATE_REFUSAL_INVALID' })
    const approver = typeof submission.approved === 'object' ? submission.approved : undefined
    if (approver !== undefined && onLateRefusal === 'rebase') throw Object.assign(new Error('REBASE_OF_APPROVED'), { code: 'REBASE_OF_APPROVED' })
    if (submission.rebaseOn !== undefined && (!Array.isArray(submission.rebaseOn) || submission.rebaseOn.some(c => typeof c !== 'string' || c.length === 0))) {
      throw Object.assign(new Error('REBASE_ON_INVALID'), { code: 'REBASE_ON_INVALID' })
    }
    const domain = this.#domainOfWrite(submission.updates)
    this.#checkExpectations(domain, submission.expects)
    // A member writes only to the groups it holds (others' keys never reach it)
    const group = this.groupOfTopic(first.topic)
    if (group !== null && this.session.authority !== null && this.isMember() && !this.holdsGroup(group)) {
      throw Object.assign(new Error(`GROUP_NOT_HELD:${first.topic}`), { code: 'GROUP_NOT_HELD' })
    }
    this.#joinOpenPage()
    // A group a removed device still reads is rekeyed before new writes go to it, when this device
    // may (where it isn't allowed to, the write goes ahead, and is rewrapped once the group rotates)
    // A group whose epoch a reader's `until` passed is rekeyed first the same way: the service and
    // peers refuse content sealed under it (`EPOCH_EXPIRED`), and a write that went out anyway (offline)
    // stays queued until the rotation after the next sync
    const latest = this.session.authority?.latest()
    if (group !== null && latest !== undefined && (latest.registers.staleGroups.has(group) || this.#epochExpired(group, latest))) {
      await this.#rotateStale().catch(() => false)
    }
    const commandOf = commandOfUpdate
    // This device's clock, kept above all that votes have closed (no service clock is trusted)
    const authorTimeMs = submission.authorTimeMs ?? this.session.nextAuthorTime(domain)
    // What a write is refused for may fall away again once it was written anew, and then both would count: so the log counts them once
    if (onLateRefusal === 'rebase' && request?.ends === undefined) request = { id: request?.id ?? bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))), ends: authorTimeMs + MAX_REQUEST_MS }
    const publicDomain = domainLabel(this.session.peerDomain(domain)) === 'public'
    if (submission.target === 'family' && !publicDomain) {
      throw Object.assign(new Error(`FAMILY_WRITE_PRIVATE:${first.topic}`), { code: 'FAMILY_WRITE_PRIVATE' })
    }
    // A session that writes to its family by default keeps private domains to this log
    const family = approver === undefined && (submission.target ?? this.#writeTarget) === 'family' && publicDomain ? familyRootOf(this.genesis) : null
    let preview: PreviewAttachment | undefined
    if (submission.preview !== undefined) {
      const { bytes, mediaType, topic = first.topic } = submission.preview
      if (!publicDomain) throw Object.assign(new Error(`PREVIEW_PRIVATE_DOMAIN:${domain}`), { code: 'PREVIEW_PRIVATE_DOMAIN' })
      if (bytes.byteLength < 1 || bytes.byteLength > PREVIEW_MAX_BYTES) throw Object.assign(new Error('PREVIEW_TOO_LARGE'), { code: 'PREVIEW_TOO_LARGE' })
      // One leaf (at most one chunk): store locally now and let publishOutbox upload it
      // alongside the entry's declared content without blocking signing or local broadcast.
      const ref = `cas:sha256-${await this.cas.put(bytes, [], 'public')}`
      preview = { topic, ref, bytes: bytes.byteLength, mediaType }
    }
    const visibility: StoredOperation['visibility'] = domainLabel(this.session.peerDomain(domain)) === 'public' ? 'public' : 'encrypted'
    const recordOf = (entry: LogEntry): StoredOperation => ({
      domain,
      factId: entry.id,
      parts: commandTopics(entry).length,
      commandIds: commandIdsOf(entry),
      authorTimeMs: entry.head.at!,
      visibility,
    })
    // Known by its operation id before the fold shows it: a change that shows the write is never
    // ahead of `operations.get` (a page reads the write's fact id as soon as it renders it)
    let early: string | null = null
    const onFactId = (_: string, entry: LogEntry) => {
      early = entry.request!.id
      this.#operations.set(early, recordOf(entry))
    }
    let resolvedShown: ShownWithKeys | undefined = submission.shown
    if (submission.refs !== undefined && submission.refs.length > 0) {
      resolvedShown = await (await import('./log-refs.js')).resolveRefs(this, submission.refs, resolvedShown)
    }
    const begins = 'mayOnlyRead' in submission && submission.mayOnlyRead === true && approver === undefined && ranAtMs === undefined
    if (begins) request ??= { id: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))) }
    const author = (running: boolean, sent?: () => void): ReturnType<LogSession['authorCommand']> => this.session.authorCommand({
      onFactId,
      topic: first.topic,
      family,
      command: commandOf(first),
      input: first.input,
      authorTimeMs,
      ...(datedByClock ? { datedByClock } : {}),
      ...(running ? { ranAtMs: authorTimeMs, running } : ranAtMs !== undefined ? { ranAtMs } : {}),
      ...(rest.length > 0 ? { more: rest.map(u => ({ topic: u.topic, command: commandOf(u), input: u.input })) } : {}),
      // Programs see it as `tx.operationId`
      ...(request !== undefined ? { request } : {}),
      // To the service at once, while its programs run here
      onSent: () => { sent?.(); this.#publicationDue() },
      ...(submission.expects !== undefined ? { expects: submission.expects } : {}),
      ...(submission.approved !== undefined ? { approved: submission.approved } : {}),
      ...(submission.content !== undefined && submission.content.length > 0 ? { content: submission.content } : {}),
      ...(resolvedShown !== undefined ? { shown: resolvedShown } : {}),
      ...(submission.signal !== undefined ? { signal: submission.signal } : {}),
      ...(preview !== undefined ? { previews: [preview] } : {}),
    })
    let authored: Awaited<ReturnType<typeof author>>
    try {
      if (!begins) authored = await author(false)
      else {
        const parts = submission.updates.map(u => ({ topic: u.topic, command: commandOf(u), input: u.input }))
        const came = await this.session.readOrWrite({
          parts, request: request!, authorTimeMs, family,
          ...(submission.expects !== undefined ? { expects: submission.expects } : {}),
          ...(submission.content !== undefined && submission.content.length > 0 ? { content: submission.content } : {}),
          ...(resolvedShown !== undefined ? { shown: resolvedShown } : {}),
          ...(submission.signal !== undefined ? { signal: submission.signal } : {}),
        }, sent => author(true, sent))
        if ('read' in came) return { stored: false, operationId: request!.id, authorTimeMs, outcomes: mapBranchOutcomes(parts, came.read.outcomes) }
        authored = came.written
      }
    } catch (error) {
      // Not stored (refused, aborted, or the store failed and the write was undone)
      if (early !== null) this.#operations.delete(early)
      throw error
    }
    const record = recordOf(authored.entry), id = authored.entry.request!.id
    this.#operations.set(id, record)
    // Kept by its request's id, its fact's, and those of its commands, which programs see (`tx.opId`)
    // Followed until final: refused later, it is rebased or reported, never lost unseen
    const folded = this.#outcomes(record)
    await this.#own.track({
      operationId: id,
      domain,
      parts: record.parts,
      updates: encodeLogWire(submission.updates.map(u => ({ topic: u.topic, command: commandOf(u), input: u.input }))),
      expects: (submission.expects ?? []).map(e => e.topic),
      onLateRefusal,
      rebaseOn: submission.rebaseOn ?? DEFAULT_REBASE_ON,
      ...(family !== null ? { family: true as const } : {}),
      ...(submission.approved !== undefined && submission.approved !== false ? { approved: true as const } : {}),
      ...(submission.content !== undefined && submission.content.length > 0 ? { content: submission.content } : {}),
      ...(submission.shown !== undefined ? { shown: encodeLogWire(submission.shown) } : {}),
      ...(request?.ends !== undefined ? { ends: request.ends } : {}),
      first: folded === null ? null : folded.outcome,
      attempts: [authored.factId],
      authorTimeMs: record.authorTimeMs,
    }, this.#operationIndexes(id, record))
      .catch(error => { throw operationError(error, id, 'track') })
    this.#own.schedule()
    return this.#operation(id, record)
  }

  /**
   * The operation record of a write this device stored under `operationId` without its record (and
   * without being followed): written now from the stored entry, followed from here as `#submit`
   * follows a new write, with the retry's options (the same request).
   */
  async #recoverOperation(operationId: string, lost: { readonly domain: string; readonly entry: LogEntry }, submission: LogSubmission): Promise<LogOperation> {
    const { domain, entry } = lost, commands = commandsOf(entry), factId = entry.id
    const record: StoredOperation = {
      domain,
      factId,
      parts: commands.length,
      commandIds: commandIdsOf(entry),
      authorTimeMs: entry.head.at!,
      visibility: domainLabel(this.session.peerDomain(domain)) === 'public' ? 'public' : 'encrypted',
    }
    this.#operations.set(operationId, record)
    await this.#followStored(operationId, record, entry, submission)
      .catch(error => { throw operationError(error, operationId, 'track') })
    perfCount('app.operation.recovered')
    return this.#operation(operationId, record)
  }

  /**
   * Writes of this device that were final and are open again, since another orderer goes on from before them
   * (`LogSession.givenUp`): followed again as `#submit` follows a new write, so one that is refused now is reported.
   */
  async #followGivenUp(entries: readonly GivenUp[]): Promise<void> {
    for (const { domain, factId } of entries) {
      const entry = this.session.ownEntry(domain, factId)
      if (entry === null || this.#own.follows(factId) || entry.commands.length === 0) continue
      await this.#followStored(factId, { domain, factId, parts: commandsOf(entry).length, commandIds: commandIdsOf(entry), authorTimeMs: entry.head.at!, visibility: 'public' }, entry, {})
    }
  }

  /** Follow a write read back from this device's store (`OwnWrites`). */
  async #followStored(operationId: string, record: StoredOperation, entry: LogEntry, submission: Pick<LogSubmission, 'onLateRefusal' | 'rebaseOn' | 'content' | 'shown'>): Promise<void> {
    const { domain, factId } = record
    const updates = commandsOf(entry).map(({ topic, command, input }) => ({ topic, command, input }))
    const folded = this.#outcomes(record)
    await this.#own.track({
      operationId,
      domain,
      parts: record.parts,
      updates: encodeLogWire(updates),
      expects: entry.expects.map(e => e.topic),
      onLateRefusal: submission.onLateRefusal ?? 'report',
      rebaseOn: submission.rebaseOn ?? DEFAULT_REBASE_ON,
      ...(entry.family !== null ? { family: true as const } : {}),
      ...(entry.approved ? { approved: true as const } : {}),
      ...(submission.content !== undefined && submission.content.length > 0 ? { content: submission.content } : {}),
      ...(submission.shown !== undefined ? { shown: encodeLogWire(submission.shown) } : {}),
      ...(entry.request?.ends !== undefined ? { ends: entry.request.ends } : {}),
      first: folded === null ? null : folded.outcome,
      attempts: [factId],
      authorTimeMs: record.authorTimeMs,
    }, this.#operationIndexes(operationId, record))
    this.#own.schedule()
  }

  readonly #own: OwnWrites

  /**
   * This device's writes refused (by the fold, its signers or the service) and not acknowledged,
   * oldest first: kept in the device store, so a refusal while the page was closed, or in another
   * tab, is listed too. A write accepted is never listed; a refusal the fold takes back is removed.
   */
  refusals(): Promise<readonly LogRefusal[]> {
    return this.#own.refusals()
  }

  /** The app showed refusal `operationId`: it leaves `refusals()`, and the write is no longer followed. */
  acknowledgeRefusal(operationId: string): Promise<void> {
    return this.#own.acknowledge(operationId)
  }

  /** Each refusal of a write of this device as this session records it (once), and each that is over (`withdrawn: true`). */
  onRefusal(listener: (refusal: LogRefusal) => void): () => void {
    return this.#own.onRefusal(listener)
  }

  /** What was final here in the domain of `name` and is so no more, until `acknowledgeGivenUp` (`LogSession.givenUp`): the app tells its person. */
  givenUp(name?: string): ReturnType<LogSession['givenUp']> { return this.session.givenUp(name) }

  acknowledgeGivenUp(name?: string, factIds?: readonly string[]): void { this.session.acknowledgeGivenUp(name, factIds) }

  onGivenUp(listener: (entries: readonly GivenUp[]) => void): () => void { return this.session.onGivenUp(listener) }

  /** How often the voters left out this device's write `factId`, and which of them did so every time (`LogSession.leftOut`). */
  leftOut(factId: string, name = ROOT_TOPIC): ReturnType<LogSession['leftOut']> { return this.session.leftOut(name, factId) }

  /** The question this device's person has to answer before the domain of `name` goes on (`LogSession.ordererToFollow`); null while there is none. */
  ordererToFollow(name?: string): ReturnType<LogSession['ordererToFollow']> { return this.session.ordererToFollow(name) }

  followOrderer(name?: string): Promise<void> { return this.session.followOrderer(name) }

  /** Recheck this device's unsettled writes now and settle what that does (rebases, reports). */
  async recheckOwnWrites(): Promise<void> {
    await this.#own.settled()
    this.#own.schedule()
    await this.#own.settled()
  }

  /**
   * A followed write across its attempts: accepted when one is (a rebased write whose original
   * turned accepted after all is not reported), pending while its newest has no outcome yet or the
   * session will write it again, refused otherwise (as its newest attempt was).
   */
  #ownState(own: OwnWriteRecord): { readonly state: OwnWriteState; readonly attempts: readonly string[] } {
    const attempts = [...own.attempts]
    // Written again by the session (late and dated by the clock): only a
    // write the session refused is (`revisedWrite` scans the domain's facts, so only then)
    while (this.session.refusalOf(attempts.at(-1)!) !== undefined) {
      const next = this.session.revisedWrite(attempts.at(-1)!)
      if (next === undefined || attempts.includes(next)) break
      attempts.push(next)
    }
    const base: StoredOperation = { domain: own.domain, factId: own.attempts[0]!, parts: own.parts, commandIds: [], authorTimeMs: own.authorTimeMs, visibility: 'public' }
    let rejected: Extract<OwnWriteState, { kind: 'rejected' }> | null = null
    for (const [i, factId] of attempts.entries()) {
      const newest = i === attempts.length - 1
      const refused = this.session.refusalOf(factId)
      if (refused !== undefined) {
        if (newest && this.session.requeuePending(factId)) return { state: { kind: 'pending' }, attempts }
        // The service takes no withdrawn write: that is why, not the author's rights
        rejected = this.session.withdrawal(own.domain, factId) !== 'none' ? { kind: 'rejected', factId, code: 'withdrawn', reason: 'the log withdrew it', final: true }
          : { kind: 'rejected', factId, code: refused.code, ...(refused.reason !== undefined ? { reason: refused.reason } : {}), final: true }
        continue
      }
      const outcome = this.#outcomes({ ...base, factId })
      const final = this.session.factStatus(own.domain, factId) === 'final'
      if (outcome?.outcome === 'accepted') return { state: { kind: 'accepted', final }, attempts }
      if (outcome === null) {
        if (newest) return { state: { kind: 'pending' }, attempts }
        continue
      }
      rejected = { kind: 'rejected', factId, code: outcome.rejectionCode ?? 'rejected', ...(outcome.lacks === undefined ? {} : { lacks: outcome.lacks }), final }
    }
    return { state: rejected ?? { kind: 'pending' }, attempts }
  }

  // --- drafts ---

  /** Loaded with the first draft, whoever opens it. */
  #drafts: Promise<LogDrafts<LogOperation>> | null = null
  get #draftsPrefix(): string { return `la/${this.logId}/draft/` }
  get #draftsOpen(): Promise<LogDrafts<LogOperation>> {
    if (this.#drafts !== null) return this.#drafts
    const drafts = Promise.all([import(/*! @chronolog-lazy */ './log-drafts.js'), this.#loadSignals()]).then(([{ draftsOf }, signals]) => draftsOf(this, {
      store: this.#store,
      prefix: this.#draftsPrefix,
      now: this.#openOptions.now ?? Date.now,
      signals,
      family: this.#writeTarget === 'family',
      domainOfWrite: updates => this.#domainOfWrite(updates),
      ranAt: (request, atMs) => { this.#ranAt(request, atMs) },
    }))
    drafts.catch(() => { if (this.#drafts === drafts) this.#drafts = null })
    this.session.onWritten((author, request, atMs) => { drafts.then(all => { all.written(author, request, atMs) }, () => undefined) })
    return this.#drafts = drafts
  }

  /** Writes what an earlier session of this device left open. */
  async #takeUpDrafts(): Promise<void> {
    if ((await this.#store.keys?.(this.#draftsPrefix) ?? []).length > 0) await (await this.#draftsOpen).takeUp()
  }

  /**
   * A write that is still open (docs/DRAFTS.md): what somebody types, drags or draws, before it is finished. The others see at once what it will come to, and see
   * each change (`amend`). It becomes one entry when it ends: with `end()`, or by itself soon after nobody changes it any more.
   */
  draft({ operationId = bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))), ...draftText }: LogDraftOptions): LogDraft<LogOperation> {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    if (!OPERATION_ID.test(operationId)) throw Object.assign(new Error('OPERATION_ID_INVALID'), { code: 'OPERATION_ID_INVALID' })
    const draft = this.#draftsOpen.then(drafts => drafts.open({ ...draftText, operationId })), ended = draft.then(open => open.ended)
    ended.catch(() => undefined)
    return {
      operationId,
      ended,
      amend: async next => (await draft).amend(next),
      end: async () => (await draft).end(),
      drop: () => { draft.then(open => { open.drop() }, () => undefined) },
    }
  }

  /** Everybody's writes that are still open, and the state as it will be once they are written. */
  get drafts(): LogDraftsApi {
    const all = () => this.#draftsOpen
    return {
      list: async () => (await all()).list(),
      query: async (topic, input) => (await all()).query(topic, input),
      topic: async name => (await all()).topic(name),
      onChange: listener => {
        let stop: (() => void) | null = null, over = false
        all().then(drafts => { if (!over) stop = drafts.onChange(listener) }, () => undefined)
        return () => { over = true; stop?.() }
      },
    }
  }

  /** Programs that ran for `operationId` saw this time: `submit` makes that write (`ranAlready`). */
  #ranAt(operationId: string, authorTimeMs: number): void {
    this.#simulated.delete(operationId)
    this.#simulated.set(operationId, authorTimeMs)
    if (this.#simulated.size > SIMULATIONS_KEPT) this.#simulated.delete(this.#simulated.keys().next().value!)
  }

  /** Sign write `own` again on the current state, as the same request (`onLateRefusal: 'rebase'`). */
  async #rebase(own: OwnWriteRecord, refused: RefusedRevision): Promise<string> {
    const [first, ...rest] = decodeLogWire(own.updates) as { readonly topic: string; readonly command: string; readonly input: unknown }[]
    const authorTimeMs = this.session.nextAuthorTime(own.domain)
    const authored = await this.session.authorCommand({
      topic: first!.topic,
      command: first!.command,
      input: first!.input,
      authorTimeMs,
      datedByClock: true,
      ...(rest.length > 0 ? { more: rest } : {}),
      ...(own.family === true ? { family: familyRootOf(this.genesis) } : {}),
      request: { id: own.operationId, ...(own.ends !== undefined ? { ends: own.ends } : {}) },
      onSent: () => { this.#publicationDue() },
      // Planned anew: each topic it relied on, as it stands now
      expects: own.expects.map(topic => ({ topic, entry: this.session.topicLastOp(topic) })),
      ...(own.content !== undefined ? { content: own.content } : {}),
      ...(own.shown !== undefined ? { shown: decodeLogWire(own.shown) as ShownWithKeys } : {}),
      // The same commands the person agreed to
      ...(own.approved === true ? { approved: true } : {}),
    })
    perfCount('app.ownWrite.rebased')
    if (!this.#operations.has(own.operationId)) await this.operations.get(own.operationId)
    const known = this.#operations.get(own.operationId)
    const { domain } = own, record: StoredOperation = {
      domain,
      factId: authored.factId,
      parts: own.parts,
      commandIds: commandIdsOf(authored.entry),
      authorTimeMs,
      visibility: known?.visibility ?? (domainLabel(this.session.peerDomain(domain)) === 'public' ? 'public' : 'encrypted'),
      revisions: [...(known?.revisions ?? []), refused],
    }
    this.#operations.set(own.operationId, record)
    await writeBytesMany(this.#store, this.#operationIndexes(own.operationId, record))
    this.#publicationDue()
    return authored.factId
  }

  /**
   * A step of a topic whose state only its owner can read (`chronolog/private-state`, docs/PRIVATE_STATE.md): runs the topic's program here, and answers once
   * the write that shows what it says is stored. The proof is made meanwhile, on `derive.runLane` if there is one, and moves the state when it is there (`proven`).
   */
  async privateStep(step: PrivateStep): Promise<PrivateStepMade> {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    return (await privateSteps()).privateStep(this, this.#openOptions.derive?.runLane, step)
  }

  /**
   * What a submission would do, without making it: each part's outcome and the touched topics'
   * state after it, folded into a fork of this device's local state (`LogSession.simulateCommand`).
   * No fact is stored or sent. `submit` with its operation id runs nothing that this ran and that still
   * holds. It is for a person to look at before they decide: a write that is to be made anyway goes to `submit`. With `signal`,
   * an abort rejects it with the signal's reason: at once for a one-shot run on a run lane
   * (`derive.runLane`), otherwise once the run in progress returns.
   */
  async simulate(submission: Pick<LogSubmission, 'updates' | 'operationId' | 'once' | 'authorTimeMs' | 'expects' | 'content' | 'shown' | 'signal'> & NamedStates): Promise<LogTrial> {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    submission.signal?.throwIfAborted()
    if (submission.operationId !== undefined && !OPERATION_ID.test(submission.operationId)) {
      throw Object.assign(new Error('OPERATION_ID_INVALID'), { code: 'OPERATION_ID_INVALID' })
    }
    const domain = this.#domainOfWrite(submission.updates)
    this.#checkExpectations(domain, submission.expects)
    const parts = submission.updates.map(u => ({ topic: u.topic, command: commandOfUpdate(u), input: u.input }))
    const request = this.#requestOf(submission)
    const operationId = request?.id ?? `sim.${bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)))}`
    const authorTimeMs = submission.authorTimeMs ?? this.session.nextAuthorTime(domain)
    const { outcomes, topicStates, onlyRead } = await this.session.simulateCommand({
      parts, request: request ?? { id: operationId }, authorTimeMs,
      ...(this.#writeTarget === 'family' && domainLabel(this.session.peerDomain(domain)) === 'public'
        ? { family: familyRootOf(this.genesis) } : {}),
      ...(submission.expects !== undefined ? { expects: submission.expects } : {}),
      ...(submission.content !== undefined && submission.content.length > 0 ? { content: submission.content } : {}),
      ...(submission.shown !== undefined ? { shown: submission.shown } : {}),
      ...(submission.signal !== undefined ? { signal: submission.signal } : {}),
      ...(submission.states !== undefined ? { states: submission.states } : {}),
    })
    submission.signal?.throwIfAborted()
    this.#ranAt(operationId, authorTimeMs)
    return {
      operationId, authorTimeMs,
      outcomes: mapBranchOutcomes(parts, outcomes),
      states: topicStates,
      onlyRead,
    }
  }

  /**
   * A SQL branch of `topic` (a `chronolog/sql` topic, or a program speaking its `exec` and `sql`
   * envelopes): an isolated candidate of the topic's database as this device holds it now, to run
   * statements on, diff, turn into a reviewable proposal, or merge as one write (`LogSqlBranch`).
   */
  async forkSql(topic: string): Promise<LogSqlBranch<LogOperation>> {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    if (!this.session.hasTopic(topic)) throw unknownTopic(topic)
    return (await import('./log-sql-branch.js')).sqlBranchOf(this, topic)
  }

  /** A write relies only on topics of its own domain: not on what it cannot read. */
  #checkExpectations(domain: string, expects: readonly EntryExpectation[] | undefined): void {
    for (const { topic } of expects ?? []) {
      if (this.session.domainOf(topic) !== domain) {
        throw Object.assign(new Error(`ASSUMPTION_CROSS_DOMAIN:${topic}`), { code: 'ASSUMPTION_CROSS_DOMAIN' })
      }
    }
  }

  /**
   * One-shot read-only SQLite join across committed domains (`docs/CROSS_DOMAIN.md §3.1`),
   * automatically opening and releasing a pinned `readView()` and reusing `SqlJoinCache`.
   */
  async sqlJoin<T = Record<string, unknown>>(
    sources: SqlJoinSources,
    sql: string,
    params: readonly JsonValue[] = [],
  ): Promise<SqlJoinResult<T>> {
    const view = await this.readView({ topics: Object.values(sources) })
    try {
      return await view.sqlJoin<T>(sources, sql, params)
    } finally {
      view.release()
    }
  }

  /** Telemetry counters for the session's `SqlJoinCache` (hits, misses, cached DB handles). */
  sqlJoinCacheStats(): SqlJoinCacheStats {
    return this.#sqlJoinCache?.stats() ?? { hits: 0, misses: 0, size: 0 }
  }

  /** A single-topic write: the reducer gets `input` as `tx.payload`, `command` as `tx.intent`. */
  write(topic: string, command: string, input: unknown, options: {
    readonly operationId?: string
    readonly once?: LogSubmission['once']
    readonly authorTimeMs?: number
    readonly target?: 'log' | 'family'
    readonly refs?: readonly LogRef[]
    readonly shown?: ShownWithKeys
  } = {}): Promise<LogOperation> {
    return this.submit({
      updates: [{ topic, command, input }],
      ...(options.operationId !== undefined ? { operationId: options.operationId } : {}),
      ...(options.once !== undefined ? { once: options.once } : {}),
      ...(options.authorTimeMs !== undefined ? { authorTimeMs: options.authorTimeMs } : {}),
      ...(options.target !== undefined ? { target: options.target } : {}),
      ...(options.refs !== undefined ? { refs: options.refs } : {}),
      ...(options.shown !== undefined ? { shown: options.shown } : {}),
    })
  }

  #operationIndexes(operationId: string, record: StoredOperation): BytesStoreEntry[] {
    const value = utf8(JSON.stringify(record))
    return [this.#operationKey(operationId), ...[record.factId, ...record.commandIds].map(id => this.#factOperationKey(id))].map(key => ({ key, value }))
  }

  #operationKey(operationId: string): string {
    return `la/${this.logId}/op/${operationId}`
  }

  #factOperationKey(factId: string): string {
    return `la/${this.logId}/fact-op/${factId}`
  }

  /**
   * The log's commands in authored order, read a page at a time: `cursor` is the previous page's
   * `next` (omit it to start at the beginning), `topics` keeps commands that touch one of them.
   * Each command carries its author, times, parts (decrypted where this device holds the key),
   * each part's outcome in the fold, and `final`. By default the page shows what the app shows:
   * final commands and, after them in authored order, the provisional ones with their current
   * outcomes (which a later-arriving earlier-authored write can still change; a command that
   * arrives behind a cursor is not on later pages, so a UI rereads from its last final place).
   * `final: true` lists final commands only, whose outcomes never change. Facts this device cannot
   * read yet are not listed until it can.
   *
   * `tail: true` gives the last `limit` matching commands instead, with `next` past everything held
   * now and `more` when older ones exist: a chat shows its tail, then on each change reads
   * `history({ topics, cursor: next })` for only what is new. Both cost the commands they return
   * and the ones the filter skips on the way, never the history before the cursor.
   */
  async history(options: { readonly topics?: readonly string[]; readonly cursor?: string; readonly limit?: number; readonly final?: boolean; readonly tail?: boolean } = {}): Promise<LogHistoryPage> {
    const { topics, limit = 50 } = options
    // Taken now: what the caller changes while the code loads changes nothing
    const wanted = topics === undefined || topics.length === 0 ? null : new Set(topics)
    const asked = { cursor: options.cursor, max: Math.max(1, Math.min(256, Math.floor(limit))), finalOnly: options.final ?? false, tail: options.tail ?? false }
    return (await import('./log-history.js')).historyPage(this, wanted, asked)
  }

  /** The finality here of the domain that `name` is in (docs/FINALITY.md); by default the root's. */
  finality(name?: string): DomainFinality {
    return this.session.finality(name)
  }

  /**
   * Ask a topic's program against its domain's final state (`LogSession.queryFinal`): every replica
   * holding that prefix answers alike and no later fact changes the answer; `pending` until then.
   */
  queryFinal(topic: string, input: unknown = null): ReturnType<LogSession['queryFinal']> {
    return this.session.queryFinal(topic, input)
  }

  /** A fact's standing here: final, accepted (inclusion certain), provisional, refused or unknown; by default in the root's domain. */
  factStatus(factId: string, name = ROOT_TOPIC): FactStatus {
    return this.session.factStatus(name, factId)
  }

  /** Whether the effect a fact has here stays (`LogSession.lasts`); by default in the root's domain. */
  lasts(factId: string, name = ROOT_TOPIC): boolean {
    return this.session.lasts(name, factId)
  }

  /**
   * Resolve once every fact this device holds in the domain is final or refused and everything shows it:
   * the final commands, the final state, `finality` and the change event (syncing, and signing as a
   * signer, meanwhile). A write of this device that came too late is waited for until it is in anew; what
   * a checkpoint stands for counts as there. What comes by itself is waited for: a device offline, a slow
   * answer, content or a key that is not there yet, a step that others may still answer. `status` says what for.
   * Rejects where this device can't get further by itself: `LOG_GONE` once the service says the log is gone, and
   * after `WAIT_PROMPT_TRIES` syncs that reached the service and brought nothing, `FOLD_INTERRUPTED` for a fold that
   * stopped on a fault or at content nobody has (`interruption`), `CONTENT_MISSING` for a program nobody has, and
   * `KEY_MISSING` for a key of the domain (`missing`). It can be asked again.
   * Never resolves for a domain whose policy is `'none'`.
   */
  async whenFinal(name?: string, options: { readonly signal?: AbortSignal } = {}): Promise<DomainFinality> {
    const d = this.session.domainOf(name ?? ROOT_TOPIC), synced = this.#synced
    const done = () => this.session.settled(d) && this.#missingKeyOf(d) === undefined
    if (done()) return this.session.finality(d)
    await new Promise<void>((resolve, reject) => {
      const check = () => {
        if (done()) { this.#settleWaiters.delete(check); resolve(); return }
        const error = this.#closed ? new Error('SESSION_CLOSED') : this.#hostGone ? this.#goneError() : options.signal?.aborted === true ? new Error('ABORTED')
          : this.#askedInVain(synced) ? this.#stoppedAt(d) : null
        if (error !== null) { this.#settleWaiters.delete(check); reject(error) }
      }
      this.#settleWaiters.set(check, d)
      options.signal?.addEventListener('abort', check, { once: true })
      if (this.#hostGone) check()
      else this.#kick(0)
    })
    return this.session.finality(d)
  }

  /**
   * Whether those this device can ask were asked often enough and brought nothing, at least once since it had synced `since` times:
   * who waits is told then what is missing. Asked is the service (`#heardAll`).
   */
  #askedInVain(since: number): boolean { return this.#synced > since && this.#broughtNothing >= WAIT_PROMPT_TRIES }

  /** A sync that was answered ended: whether it left the same waiting as the one before. */
  #heardAll(): void {
    const waits = `${this.#waitingFor()}${this.#syncError ?? ''}`
    this.#synced++
    this.#broughtNothing = waits === this.#lastWaited ? this.#broughtNothing + 1 : 0
    this.#lastWaited = waits
  }

  /** The key of `domain`'s own group that this device waits for. */
  #missingKeyOf(domain: string): { readonly group: string; readonly epoch: string } | undefined {
    const spec = this.session.domains.find(d => d.domain === domain), label = spec === undefined ? 'public' : domainLabel(spec)
    return label === 'public' ? undefined : this.#missingKeys().find(k => k.group === label)
  }

  /** What `domain` lacks to be read on, as the error a wait for it ends with; null: nothing, or a step that somebody may still answer. */
  #stoppedAt(domain: string): Error | null {
    const interruption = this.session.interruptedFolds.get(domain), missing = this.#missingKeyOf(domain)
    if (this.#syncError?.startsWith('CONTENT_MISSING:') === true) return Object.assign(new Error(this.#syncError), { code: 'CONTENT_MISSING' })
    if (interruption !== undefined && interruption.reason !== 'derivation-pending' && (interruption.reason !== 'missing-content' || interruption.missing.some(h => this.session.contentAbsent(h)))) return Object.assign(new Error(interruption.message), { code: 'FOLD_INTERRUPTED', interruption })
    return missing === undefined ? null : Object.assign(new Error(`KEY_MISSING: the key of ${missing.group}, epoch ${missing.epoch}`), { code: 'KEY_MISSING', missing })
  }

  /** Export the locally held entries, votes and signed facts. A sealed fact requested by id is disclosed as plaintext. */
  exportHistory(request: LogHistoryRequest): Promise<LogHistoryExport> {
    return this.session.exportHistory(request)
  }

  /** This device's writes, by the caller's operation id or by fact id. */
  readonly operations = {
    get: async (operationId: string): Promise<LogOperation | null> => {
      let record = this.#operations.get(operationId)
      if (record === undefined && OPERATION_ID.test(operationId)) {
        const raw = (await this.#store.get(this.#operationKey(operationId)))
          ?? (FACT_ID.test(operationId) ? await this.#store.get(this.#factOperationKey(operationId)) : null)
        if (raw !== null) {
          record = JSON.parse(new TextDecoder().decode(raw)) as StoredOperation
          this.#operations.set(operationId, record)
        }
      }
      if (record === undefined) return null
      if (record.authorTimeMs <= this.session.startsAfter(record.domain)) await this.session.holdEarlier(record.domain)
      // What its commands answered lies with their topics
      const engine = this.session.getEngine(record.domain)
      for (let i = 0; i < record.parts; i++) { const topic = engine.getOutcome(record.factId, i)?.topic; if (topic !== undefined) await engine.hydrateTopics([topic]) }
      return this.#operation(operationId, record)
    },
    /**
     * A stored write is retried by every sync until the service settles or refuses it: retrying syncs now.
     * One refused for good is signed again on the current state, under the same operation id.
     * Where it waits for a step this device lets rest after several faults (`pending.resting`), that step runs again.
     */
    retry: async (operationId: string): Promise<LogOperation | null> => {
      const op = await this.operations.get(operationId)
      if (op === null) return null
      if (await this.#own.signAgain(operationId)) return this.operations.get(operationId)
      this.#asked()
      const { domain } = this.#operations.get(operationId)!
      if (this.session.interruptedFolds.has(domain)) void this.session.retryFold(domain).catch(() => undefined)
      return op
    },
    /** Inspections of one write as it changes, until `signal` aborts or the session closes. */
    subscribe: (params: { readonly operationId: string; readonly signal?: AbortSignal }): AsyncIterable<LogOperationInspection> => {
      return observeOperation<LogOperationInspection>(this, params, {
        key: value => JSON.stringify([value.opId, value.status, value.materialized?.outcome, value.materialized?.rejectionCode, value.materialized?.rejectedAt, value.finalized, value.lasts, value.pending]),
        terminal: value => value.finalized,
      })
    },
  }

  /** What a write of `domain` without an outcome waits for: what the fold stopped at, or the key it is to be sealed under. */
  #pendingOf(domain: string): FoldInterruption | null {
    const stopped = this.session.interruptedFolds.get(domain), key = stopped === undefined ? this.#missingKeyOf(domain) : undefined
    return stopped ?? (key === undefined ? null : { reason: 'key-missing', missing: [], key, message: `KEY_MISSING: the key of ${key.group}, epoch ${key.epoch}` })
  }

  #outcomes(record: StoredOperation): LogMaterialized | null {
    // Past the limit for guests: it is written again
    if (this.session.waitsFor(record.factId) !== null) return null
    const engine = this.session.getEngine(record.domain)
    const outcomes: CommandOutcomeRecord[] = []
    for (let i = 0; i < record.parts; i++) {
      const o = this.session.factStatus(record.domain,record.factId) === 'final'
        ? this.session.settledOutcome(record.domain,record.factId,i) : engine.getOutcome(record.factId, i)
      if (o === undefined) return null
      outcomes.push(o)
    }
    return outcomeOf(record.factId, this.revision, outcomes)
  }

  #operation(operationId: string, first: StoredOperation): LogOperation {
    const inspect = (): LogOperationInspection => {
      const { record, revisions } = this.#current(operationId, first)
      const withdrawal = this.session.withdrawal(record.domain, record.factId)
      const refused = withdrawal === 'none' ? this.#refused(record) : null, materialized = withdrawal === 'none' ? refused ?? this.#outcomes(record) : this.#withdrawnOutcome(record)
      const finalized = refused !== null || (withdrawal === 'none' ? this.session.factStatus(record.domain, record.factId) === 'final' && materialized !== null : withdrawal === 'final')
      return {
        applicationId: this.applicationId,
        author: this.id,
        authorTimestampMs: String(record.authorTimeMs),
        opId: record.factId,
        operationId,
        visibility: record.visibility,
        stored: true,
        pending: materialized !== null ? null : this.session.waitsFor(record.factId) ?? this.#pendingOf(record.domain),
        materialized,
        finalized,
        lasts: finalized || (withdrawal === 'none' && materialized !== null && this.session.lasts(record.domain, record.factId)),
        status: this.#status(record),
        excluded: false,
        revisions,
      }
    }
    return {
      // The fact it was first signed as, across revisions and reopens
      id: first.revisions?.[0]?.factId ?? first.factId,
      operationId,
      commandIds: first.commandIds,
      stored: true,
      inspect: () => Promise.resolve(inspect()),
      materialized: options => this.#folded(operationId, first, options?.signal).catch(error => { throw operationError(error, operationId, 'materialized') }),
      finalized: options => this.#settled(operationId, first, options?.signal).catch(error => { throw operationError(error, operationId, 'finalized') }),
    }
  }

  /**
   * Where write `first` stands now: a write refused as late is written again as a
   * new fact by the session (`LogSession.revisedWrite`); the record follows it (and is kept so), and
   * the facts it replaced are its revisions.
   */
  #current(operationId: string, first: StoredOperation): { readonly record: StoredOperation; readonly revisions: readonly RefusedRevision[] } {
    const known = this.#operations.get(operationId) ?? first
    const revisions = [...(known.revisions ?? [])]
    let record = known
    for (let next = this.session.revisedWrite(record.factId); next !== undefined && next !== record.factId; next = this.session.revisedWrite(record.factId)) {
      // Refused as late (`late`), or rebased after a refusal in the fold
      const refused = this.session.refusalOf(record.factId), folded = refused === undefined ? this.#outcomes(record) : null
      revisions.push({ factId: record.factId, code: refused?.code ?? folded?.rejectionCode ?? 'late', ...(folded?.lacks === undefined ? {} : { lacks: folded.lacks }) })
      const entry = this.session.knownFact(record.domain, next)
      record = { ...record, factId: next, authorTimeMs: entry?.head.at ?? record.authorTimeMs, revisions }
    }
    if (record !== known) {
      this.#operations.set(operationId, record)
      const bytes = utf8(JSON.stringify(record))
      void this.#store.put(this.#operationKey(operationId), bytes).catch(() => undefined)
      void this.#store.put(this.#factOperationKey(record.factId), bytes).catch(() => undefined)
    }
    return { record, revisions }
  }

  /** A write the log withdrew counts as never sent, whatever its signers decided and the fold still shows. */
  #withdrawnOutcome(record: StoredOperation): LogMaterialized {
    return { opId: record.factId, revision: this.revision, outcome: 'rejected', rejectionCode: 'withdrawn' }
  }

  /** The refusal of a write that never enters the log, or null: also for one that is written again, past the guest limits or late (`requeuePending`). */
  #refused({ factId }: StoredOperation): LogMaterialized | null {
    const refused = this.session.refusalOf(factId)
    if (refused === undefined || this.session.requeuePending(factId)) return null
    return { opId: factId, revision: this.revision, outcome: 'rejected', rejectionCode: refused.code, ...(refused.reason === undefined ? {} : { rejectionReason: refused.reason }) }
  }

  /** Where a write of this device stands (`refused`: the service refused it for good, its signers refused it as late, or the log withdrew it). */
  #status(record: StoredOperation): 'provisional' | 'accepted' | 'final' | 'refused' {
    if (this.#refused(record) !== null || this.session.withdrawal(record.domain, record.factId) === 'final') return 'refused'
    // Its signers refused it as late, and it is written again
    if (this.session.requeuePending(record.factId)) return 'provisional'
    const status = this.session.factStatus(record.domain, record.factId)
    return status === 'unknown' ? 'provisional' : status
  }

  /**
   * The write's outcome in this device's fold, as soon as the fold has it (or the service's refusal
   * for good). Never a wait for finality: a fold that does not hold the write yet (a rebuild under
   * way, a fold interrupted before it) answers on the change that brings it. A write refused as
   * late and written again answers for its current revision. Rejects with `FOLD_INTERRUPTED` and its
   * `interruption` where this device stands still before the write at a step that it lets rest
   * (`FoldInterruption.resting`). The write stays, and `operations.retry` goes on.
   */
  async #folded(operationId: string, first: StoredOperation, signal?: AbortSignal): Promise<LogMaterialized> {
    // What it came to on a state that is still on its way nobody knows yet
    await this.session.arrived([first.domain], signal)
    return this.#whenOutcome(operationId, first, this.#foldWaiters, record => this.#outcomes(record), signal)
  }

  #settled(operationId: string, first: StoredOperation, signal?: AbortSignal): Promise<LogMaterialized> {
    // Final, not merely settled: an earlier peer write still to be pulled could change the outcome
    return this.#whenOutcome(operationId, first, this.#settleWaiters, record =>
      this.session.factStatus(record.domain, record.factId) === 'final' ? this.#outcomes(record) : null, signal)
  }

  #whenOutcome(
    operationId: string,
    first: StoredOperation,
    waiters: Map<() => void, string>,
    outcome: (record: StoredOperation) => LogMaterialized | null,
    signal?: AbortSignal,
  ): Promise<LogMaterialized> {
    // A write the service refused for good is final too: it never reaches the log (unless it was
    // written again)
    const read = (): LogMaterialized | null => {
      const { record } = this.#current(operationId, first)
      // Withdrawn: the local outcome says so at once, the final one when no signer can refuse the withdrawal any more
      const withdrawal = this.session.withdrawal(record.domain, record.factId)
      if (withdrawal !== 'none') return withdrawal === 'final' || waiters === this.#foldWaiters ? this.#withdrawnOutcome(record) : null
      const refused = this.#refused(record)
      if (refused !== null) return refused
      // Written again (`LogSession.requeuePending`): its next revision answers
      if (this.session.refusalOf(record.factId) !== undefined) return null
      const out = outcome(record)
      // Whoever waits for it to be final isn't held up by what others write meanwhile
      if (out === null && waiters === this.#settleWaiters) this.session.askClosing(record.domain, record.factId)
      return out
    }
    if (signal?.aborted) return Promise.reject(new Error('ABORTED'))
    const now = read()
    if (now !== null) return Promise.resolve(now)
    if (this.#closed || this.session.closed) return Promise.reject(new Error('SESSION_CLOSED'))
    // The fold goes on without the service; no write settles without it
    const gone = (): boolean => this.#hostGone && waiters === this.#settleWaiters
    /** What this device stands still at, before the write. */
    const rests = (): FoldInterruption | null => {
      const at = waiters === this.#foldWaiters ? this.session.interruptedFolds.get(this.#current(operationId, first).record.domain) : undefined
      return at?.resting === true ? at : null
    }
    return new Promise((resolve, reject) => {
      const remove = () => {
        waiters.delete(check)
        signal?.removeEventListener('abort', check)
      }
      const check = () => {
        // A closed log session answers no read: a waiter its abort wakes after `close` ends here
        const got = this.session.closed ? null : read()
        if (got !== null) {
          remove()
          resolve(got)
          return
        }
        const ended = this.#closed || this.session.closed, stopped = ended ? null : rests()
        if (ended || gone() || stopped !== null || signal?.aborted === true) {
          remove()
          reject(ended ? new Error('SESSION_CLOSED') : gone() ? this.#goneError()
            : stopped !== null ? Object.assign(new Error(stopped.message), { code: 'FOLD_INTERRUPTED', interruption: stopped }) : new Error('ABORTED'))
        }
      }
      waiters.set(check, first.domain)
      signal?.addEventListener('abort', check, { once: true })
      if (gone() || rests() !== null) check()
      else if (waiters === this.#settleWaiters) this.#kick(0)
    })
  }

  // --- roles (the log's authority as this device folded it) ---

  /**
   * Whether somebody has `word` at a place: one of `LOG_WORDS`, one that the log declares (`<ns>.<name>`), or `do:<command>`. `at` is a topic by its name, `/`
   * for the whole page (the default), or `topic:`, `branch:`, `keys:` with a name; `who` a key or its id (default: this device). It is what the log goes by
   * when it takes a write there, and throws at a word that the log doesn't know (`capability:unknown`). What a command needs says `needOf`.
   */
  can(word: string, asking?: AskingRight): boolean {
    const asked = askedRight(asking, this.id), whoMay = this.session.authority?.whoMay(Number.MAX_SAFE_INTEGER)
    return whoMay === undefined ? mayWithout(false, word) : mayBy(whoMay, word, asked)
  }

  /** All words of somebody at a place, sorted (`can`). */
  rights(asking?: AskingRight): readonly string[] {
    const { at, who } = askedRight(asking, this.id)
    return this.session.authority?.whoMay(Number.MAX_SAFE_INTEGER).words(who, at) ?? []
  }

  /**
   * The word that `command` of `topic` needs besides `write`, as the topic's program declares it, or null. The log refuses the command without it, so with
   * `can(word, { at: topic })` a screen knows beforehand whether a button is of use.
   */
  needOf(topic: string, command: string): Promise<string | null> {
    return this.session.needOf(topic, command)
  }

  /**
   * Whether `principalHex` may form direct WebRTC peer links on this log: any admitted reader, or
   * an unbanned guest permitted to signal on an open public-signal log (guests receive public
   * domains only; private domains remain restricted to group-holding members).
   */
  canPeerLink(principalHex: string = this.id): boolean {
    if (this.can('read', { who: principalHex })) return true
    if (domainLabel(domainRecordOf(this.genesis, ROOT_TOPIC)) !== 'public') return false
    const regs = this.session.authority?.latest().registers
    if (regs === undefined) return false
    return guestMaySignal(regs, principalHex, this.session.signedInGuest(principalHex), (this.#openOptions.now ?? Date.now)())
  }

  /**
   * Until when `principalHex` may stay linked with no change of the log's authority (`canPeerLink`):
   * the end of a signed-in guest's sign-in window, or null (a reader, a guest where anyone may
   * write, or one not linkable now: only an authority change moves those).
   */
  #peerLinkUntil(principalHex: PrincipalId): number | null {
    if (this.can('read', { who: principalHex })) return null
    const regs = this.session.authority?.latest().registers
    if (regs === undefined || opensWrites(regs, ANYONE)) return null
    return this.session.signedInGuest(principalHex)?.expiresAtMs ?? null
  }

  /** Whether somebody is in: they have any word on the whole page. */
  isMember(principalHex: string = this.id): boolean {
    return this.rights({ who: principalHex }).length > 0
  }

  // --- members and keys ---

  /** The log's members as this device folded its authority. */
  members(): readonly LogMember[] {
    const view = this.session.authority
    if (view === null) return []
    const at = view.latest(), { words } = view.whoMay(Number.MAX_SAFE_INTEGER)
    const out: LogMember[] = [], seats = new Map<string, Map<string, SeatOfPerson>>(), places = new Map<string, string>()
    for (const { group, member, seen, replaces } of at.registers.groupMembers.values()) if (seen !== undefined) {
      if (replaces !== undefined) places.set(member, replaces)
      const { source } = fromOf(group)!
      seats.set(member, (seats.get(member) ?? new Map<string, SeatOfPerson>()).set(`${source}/${seen.seat}`, [source, seen.seat]))
    }
    for (const principalHex of view.members(Number.MAX_SAFE_INTEGER)) {
      const accountId = at.registers.accounts.get(principalHex)
      const keyringScope = at.registers.keyringScopes.get(principalHex)
      const displayName = at.registers.displayNames.get(displayNameKey(principalHex, accountId))
      const worksFor = workerOf(at.registers, principalHex), from = seats.get(personOf(at.registers, deviceSubjectOf(principalHex)))
      out.push({
        principalHex,
        role: pageRoleOf(this.#authorityGenesis, at.registers, principalHex),
        ...(accountId !== undefined ? { accountId } : {}),
        ...(keyringScope !== undefined ? { keyringScope } : {}),
        ...(worksFor !== undefined ? { worksFor } : {}),
        ...(at.registers.keyringOwners.has(principalHex) ? { keyringOwner: at.registers.keyringOwners.get(principalHex)! } : {}),
        ...(at.registers.settledJoins.get(principalHex) === false ? { attested: true as const } : {}),
        ...(at.registers.returned.has(principalHex) ? { returned: at.registers.returned.get(principalHex)! } : {}),
        ...(from !== undefined ? { seats: [...from.values()] } : {}),
        ...(places.has(deviceSubjectOf(principalHex)) ? { replaces: places.get(deviceSubjectOf(principalHex))! } : {}),
        ...(/^agent:./u.test(at.registers.accountOf(principalHex) ?? '') ? { agent: true as const } : {}),
        capabilities: words(principalHex, PAGE),
        wrapKey: at.registers.wrapKeys.has(principalHex),
        ...(displayName !== undefined ? { displayName } : {}),
      })
    }
    return out
  }

  /** The keyrings among the members (`enrollKeyring`), only those kept for `scope`, or of the account `accountId`, when given. */
  keyrings(options: { readonly scope?: string; readonly accountId?: string } = {}): readonly LogMember[] {
    return this.members().filter(m => m.keyringScope !== undefined && (options.scope === undefined || m.keyringScope === options.scope) &&
      (options.accountId === undefined || m.keyringOwner?.accountId === options.accountId))
  }

  /** The keyrings of the account `accountId` that were removed: whose fact did it, and when. Enrolled again, one is a member once more. */
  removedKeyrings(accountId: string): readonly (RemovedKeyring & { readonly keyringHex: PrincipalId })[] {
    return [...this.session.authority?.latest().registers.removedKeyrings ?? []].filter(([, k]) => k.accountId === accountId)
      .map(([keyringHex, k]) => ({ keyringHex, ...k })).sort((x, y) => y.removedAtMs - x.removedAtMs || (x.keyringHex < y.keyringHex ? -1 : 1))
  }

  /**
   * Name this member for the others (`members()[].displayName`): its account's name when it
   * signed in with one (every device of the account shows it), else its key's; `null` clears it.
   * Any member names itself, and only itself.
   */
  async setDisplayName(displayName: string | null): Promise<void> {
    if (displayName !== null && !validDisplayName(displayName)) {
      throw Object.assign(new Error('DISPLAY_NAME_INVALID'), { code: 'DISPLAY_NAME_INVALID' })
    }
    await this.#authority([{ relation: 'display_name', displayName }])
  }

  /** The role approving a waiting device grants unless the approver names one: its invite's, else the page's default (null: none). */
  #requestedRole(request: JoinRequest): string | null {
    // A key with a limit comes in with that
    return request.limit !== undefined || request.signIn !== undefined ? null : request.role ?? this.defaultRole
  }

  get #authorityGenesis(): ReturnType<typeof authorityGenesisOf> {
    return authorityGenesisOf(this.genesis)
  }

  // --- grants (docs/AUTHORITY_MODEL.md) ---

  /** Every grant on the page as this device folded its authority: subject, role, target and until. */
  grants(): readonly GrantRegister[] {
    return [...(this.session.authority?.latest().registers.grants.values() ?? [])]
  }

  /**
   * Grant `role` on `target` (the page by default; `keys:`, `branch:`, `topic:`) to
   * `subject`: a key (`pid:<id>`, or the key or its id in hex), `acct:<id>`, a group (`grp:`), the keyrings
   * of a scope (`keyring:<scope>`, `enrollKeyring`), `@anyone`, `@signed-in` or an attested
   * organization group (`org:<kind>:<id>`). Needs `admit` on the target
   * and every capability of the role there; `untilMs` lapses it at that authority time. A grant that
   * narrows who reads a key group rotates its key.
   */
  async grant(params: { readonly subject: string; readonly role: string; readonly target?: string; readonly untilMs?: number }): Promise<void> {
    await this.#authority([{ relation: 'grant', subject: subjectOf(params.subject), role: params.role, target: params.target ?? PAGE, ...(params.untilMs !== undefined ? { untilMs: params.untilMs } : {}) }])
    await this.#handOnKeys()
  }

  /** Revoke a grant (needs what granting it needs); key groups it let read rotate. */
  async revokeGrant(params: { readonly subject: string; readonly role: string; readonly target?: string }): Promise<void> {
    await this.#authority([{ relation: 'revoke_grant', subject: subjectOf(params.subject), role: params.role, target: params.target ?? PAGE }])
    await this.#rotateStale()
    await this.#handOnKeys()
  }

  /** The page's roles: the standard five as the page holds them now, and any it defined. */
  roles(): readonly RoleDefinition[] {
    return [...(this.session.authority?.latest().registers.roleDefs.values() ?? [])]
  }

  /** Define or change a role (`caps` its capabilities; needs `govern` and each of them), or delete an unused one (`null`). */
  async defineRole(name: string, def: { readonly label: string; readonly caps: readonly string[] } | null): Promise<void> {
    await this.#authority([{ relation: 'role', name, ...(def === null ? { label: '', caps: null } : { label: def.label, caps: [...def.caps] }) }])
  }

  /** Members of named groups (`grp:<name>`), each with its expiry if any. */
  groupMembers(): readonly GroupMemberRegister[] {
    return [...(this.session.authority?.latest().registers.groupMembers.values() ?? [])]
  }

  /** Add `member` (a subject, or a group) to `group` (needs `admit` and to dominate the group). */
  async addGroupMember(group: string, member: string, options: { readonly untilMs?: number } = {}): Promise<void> {
    await this.#authority([{ relation: 'group_member', group, member: subjectOf(member), ...(options.untilMs !== undefined ? { untilMs: options.untilMs } : {}) }])
    await this.#handOnKeys()
  }

  /** Remove `member` from `group`; key groups it read through the group rotate. */
  async removeGroupMember(group: string, member: string): Promise<void> {
    await this.#authority([{ relation: 'group_member', group, member: subjectOf(member), remove: true }])
    await this.#rotateStale()
    await this.#handOnKeys()
  }

  // --- circles ---

  /** The page's circles and who is in each. Everybody on the page sees that much, and nobody outside a circle what it is for. */
  circles(): readonly LogCircle[] {
    const regs = this.session.authority?.latest().registers
    if (regs === undefined) return []
    return [...regs.circles].map(([id, circle]) => ({
      id, keepers: [...circle].flatMap(([m, keeps]) => (keeps ? [m] : [])), members: [...circle].flatMap(([m, keeps]) => (keeps ? [] : [m])),
    }))
  }

  /**
   * Start a circle: this device and those named share a key that nobody else on the page has, whoever
   * governs it included. Returns its id, for `sealFor`. Name a person's every device: members are devices.
   */
  async startCircle(others: { readonly keepers?: readonly string[]; readonly members?: readonly string[] } = {}): Promise<string> {
    const id = circleId(this.id, bytesToHex(crypto.getRandomValues(new Uint8Array(16))))
    await this.changeCircle(id, { ...others, keepers: [this.id, ...(others.keepers ?? [])] })
    return id
  }

  /**
   * Change who is in a circle: a keeper anybody, a member itself and its own person's other devices. All
   * who stay get a new key with it, so whoever leaves reads nothing sealed later, and whoever comes
   * nothing sealed before. A device that leaves cannot make that key: one of the others does when it next syncs.
   */
  async changeCircle(id: string, change: { readonly keepers?: readonly string[]; readonly members?: readonly string[]; readonly gone?: readonly string[] }): Promise<void> {
    const at = this.session.authority?.latest()
    if (at === undefined) throw new Error('SESSION_NOT_SYNCED')
    const list = (keys: readonly string[] = []): PrincipalId[] => [...new Set(keys.map(principalOf))].sort()
    const keepers = list(change.keepers), members = list(change.members), gone = list(change.gone)
    const assertion: AuthorityAssertion = { relation: 'circle', circle: id, keepers, members, gone }
    const circle = at.registers.circles.get(id), was = (who: PrincipalId): boolean => circle?.has(who) === true
    const moves = [...keepers, ...members].some(who => !was(who)) || gone.some(was)
    if (!moves || gone.includes(this.id)) await this.#authority([assertion])
    else await this.#startEpochs([id], { removed: new Set(gone), before: [assertion], added: new Set([...keepers, ...members]) })
  }

  /** Hand every earlier key of a circle that this device holds to `member`: it then reads what was sealed before it came. */
  async shareCircleHistory(id: string, member: string): Promise<void> {
    const principalHex = principalOf(member)
    const at = this.session.authority?.latest()
    if (at === undefined || !isCircle(id) || !this.holdsGroup(id) || !this.holdsGroup(id, principalHex)) throw Object.assign(new Error(`CIRCLE_NOT_IN:${id}`), { code: 'CIRCLE_NOT_IN' })
    const wrapKey = at.registers.wrapKeys.get(principalHex)
    if (wrapKey === undefined) throw Object.assign(new Error('WRAP_KEY_MISSING'), { code: 'WRAP_KEY_MISSING' })
    const lockboxes: GroupLockbox[] = []
    for (const epoch of at.registers.groups.get(id)!.epochs.keys()) {
      const held = this.session.getGroupKey(id, epoch)
      if (held !== null) lockboxes.push(await sealGroupLockbox({ logId: this.logId, group: id, epochKey: held.key, recipientHex: principalHex, recipientWrapPublicKey: hexToBytes(wrapKey) }))
    }
    await this.session.storeLockboxes(lockboxes)
    this.#mesh?.pushLockboxes(lockboxes)
  }

  /**
   * Seal `value` so that only the circle's members read it, for the one `place` where it will stand (the topic, row and
   * column, say): `openSealed` needs the same. While the circle is due a new key and this device cannot make it, it throws `CIRCLE_KEY_DUE`.
   */
  async sealFor(circle: string, value: JsonValue, place: readonly string[]): Promise<SealedCell> {
    const due = (): boolean => { const at = this.session.authority?.latest(); return at !== undefined && (at.registers.staleGroups.has(circle) || this.#epochExpired(circle, at)) }
    if (!isCircle(circle) || !this.holdsGroup(circle)) throw Object.assign(new Error(`CIRCLE_NOT_IN:${circle}`), { code: 'CIRCLE_NOT_IN' })
    if (due()) await this.#rotateStale().catch(() => false)
    const held = this.session.getGroupKey(circle)
    if (due() || held === null || held.epoch !== this.session.authority?.latest().registers.groups.get(circle)?.currentEpoch) throw Object.assign(new Error(`CIRCLE_KEY_DUE:${circle}`), { code: 'CIRCLE_KEY_DUE' })
    return sealCell(circle, held, value, place)
  }

  /** The look for keys shared with this device (`shareCircleHistory`), until boxes come in or it syncs on request. */
  #sharedKeys: Promise<number> | null = null

  /** What is in a sealed cell, or why this device cannot tell: it has no key for it (`no-key`), or it is no cell sealed for this `place` (`damaged`). */
  async openSealed(cell: unknown, place: readonly string[]): Promise<OpenedCell> {
    if (!isSealedCell(cell)) return { ok: false, reason: 'damaged' }
    let held = this.session.getGroupKey(cell.circle, cell.epoch)
    // An earlier key somebody shared since: asked for once until there are new boxes, however many cells lack it
    if (held === null && this.holdsGroup(cell.circle) && this.session.online) {
      await (this.#sharedKeys ??= this.session.adoptGroupKeys().catch(() => 0))
      held = this.session.getGroupKey(cell.circle, cell.epoch)
    }
    if (held === null) return { ok: false, reason: 'no-key' }
    try { return { ok: true, value: await openCell(cell, held.key, place) } } catch { return { ok: false, reason: 'damaged' } }
  }

  // --- key groups ---

  /** Whether `principalHex` (this device by default) is a member entitled to `group`'s keys. */
  holdsGroup(group: string, principalHex: string = this.id): boolean {
    const at = this.session.authority?.latest()
    if (at === undefined) return false
    return this.can('read', { who: principalHex }) && groupAdmits(this.#authorityGenesis, at.registers, group, principalHex, this.#keyTime(at))
  }

  /**
   * The authority time keys are given out at: this device's clock, never before the newest authority
   * fact. A reader whose `until` passed is no longer entitled, even on a log no fact followed it on.
   */
  #keyTime(at: AuthorityAt): number {
    return Math.max(this.session.nowMs(), at.timeMs + 1)
  }

  /** Whether a reader's `until` passed since `group`'s current epoch started (`epochReaderExpired`): it is rotated before anything is sealed under it. */
  #epochExpired(group: string, at: AuthorityAt): boolean {
    const g = at.registers.groups.get(group)
    return g !== undefined && epochReaderExpired(authorityGenesisOf(this.genesis), at.registers, group, g.currentEpoch, this.#keyTime(at))
  }

  /** The key group a topic's domain is encrypted under (null for a public topic). */
  groupOfTopic(topic: string): string | null {
    const label = domainLabel(this.session.peerDomain(this.session.domainOf(topic))!)
    return label === 'public' ? null : label
  }

  /** Members entitled to `group`'s keys who published a wrap key, other than this device. */
  #recipients(group: string, except: ReadonlySet<string> = NO_ONE, explicitRecipient: string | null = null, added: ReadonlySet<string> = NO_ONE): LogMember[] {
    const authority = this.session.authority
    if (!authority) return []
    const latest = authority.latest()
    // Keys go out on the authority as this device folds it, provisional admissions included: a new
    // member never waits for finality. Should the log refuse an admission later (late), the group
    // gets another key (`#followPending`, and `pending` of the epoch's entry)
    // A keyring gets its own keys too: whoever comes in as it next has nothing of this session
    const self = latest.registers.keyringScopes.has(this.id) ? null : this.id
    return this.members().filter(m => {
      if (m.principalHex === self || except.has(m.principalHex) || !m.wrapKey || !m.capabilities.includes('read')) return false
      if (added.has(m.principalHex)) return true
      if (!this.holdsGroup(group, m.principalHex)) return false
      // An administrator explicitly admitting or enrolling/repairing a keyring chooses that recipient directly.
      if (explicitRecipient !== null && m.principalHex === explicitRecipient) return true
      return groupAdmits(this.#authorityGenesis, latest.registers, group, m.principalHex, this.#keyTime(latest))
    })
  }

  /** Whether the final authority has this epoch of `group`. */
  #finalEpoch(group: string, epoch: string): boolean {
    const authority = this.session.authority, finality = this.session.finality(AUTHORITY_DOMAIN)
    return authority !== null && (finality.policy === null || authority.atTime(finality.finalThroughMs ?? -1).registers.groups.get(group)?.epochs.has(epoch) === true)
  }

  /** Whether the final authority admits `principalHex` to `group` with the wrap key it has now. */
  #finallyAdmitted(group: string, principalHex: PrincipalId): boolean {
    const authority = this.session.authority
    if (!authority) return false
    const finality = this.session.finality(AUTHORITY_DOMAIN)
    // A log whose authority has no signers ('none') is never final: its latest state decides
    if (finality.policy === null) return true
    const through = finality.finalThroughMs ?? -1
    const settled = authority.atTime(through)
    return authority.can(principalHex, 'read', this.logId, through) && groupAdmits(this.#authorityGenesis, settled.registers, group, principalHex) &&
      settled.registers.wrapKeys.get(principalHex) === authority.latest().registers.wrapKeys.get(principalHex)
  }

  #pendingKey(): string {
    return `la/${this.logId}/pending-keys`
  }

  /** Who may have which group's key though their admission isn't final yet: group → member → the newest epoch they may have it of (`#followPending`). */
  readonly #pending = new Map<string, Map<PrincipalId, string>>()

  async #loadPending(): Promise<void> {
    const raw = await this.#store.get(this.#pendingKey())
    if (raw === null) return
    try {
      for (const [group, members] of Object.entries(JSON.parse(new TextDecoder().decode(raw)) as Record<string, Record<string, string>>)) {
        this.#pending.set(group, new Map(Object.entries(members).filter((m): m is [PrincipalId, string] => isPrincipalId(m[0]) && typeof m[1] === 'string')))
      }
    } catch { /* unreadable: nobody to follow */ }
  }

  #keepingPending: Promise<unknown> = Promise.resolve()
  #keepPending(): void {
    const key = this.#pendingKey(), record = Object.fromEntries([...this.#pending].map(([group, members]) => [group, Object.fromEntries(members)]))
    this.#keepingPending = this.#keepingPending.then(async () => {
      if (Object.keys(record).length > 0) await this.#store.put(key, utf8(JSON.stringify(record)))
      else if (this.#store.delete !== undefined) await this.#store.delete(key)
      else await this.#store.put(key, utf8('{}'))
    }).catch(() => undefined)
  }

  /**
   * Keys go out before an admission is final, whoever hands them out: so every member's device follows who may have one. A member
   * whose admission is final is done with, and so is one who isn't let in any more once a newer epoch is final: until then that may be refused, and
   * theirs is the newest again.
   */
  #followPending(): void {
    const latest = this.session.authority?.latest()
    if (latest === undefined) return
    const { policy, finalThroughMs } = this.session.finality(AUTHORITY_DOMAIN)
    if (this.#pending.size === 0 && (policy === null || (finalThroughMs ?? -1) >= latest.timeMs)) return
    let changed = false
    for (const [group, g] of latest.registers.groups) {
      if (!this.#mayStart(group)) continue
      const before = this.#pending.get(group), members = new Map(before), readers = new Set(this.#recipients(group).map(m => m.principalHex))
      for (const id of new Set([...members.keys(), ...readers])) {
        if (this.#finallyAdmitted(group, id)) members.delete(id)
        else if (readers.has(id)) members.set(id, g.currentEpoch)
        // The epoch itself was refused: they may have the one before
        else if (!g.epochs.has(members.get(id)!)) members.set(id, g.currentEpoch)
        else if (this.#isNewer(g, members.get(id)!) && this.#finalEpoch(group, g.currentEpoch)) members.delete(id)
      }
      if (members.size === (before?.size ?? 0) && [...members].every(([id, epoch]) => before?.get(id) === epoch)) continue
      changed = true
      if (members.size > 0) this.#pending.set(group, members)
      else this.#pending.delete(group)
    }
    if (changed) this.#keepPending()
  }
  /** Whether the group has a newer epoch than this one. */
  #isNewer(g: GroupEpochRegister, epoch: string): boolean { return g.epochs.get(g.currentEpoch)! > (g.epochs.get(epoch) ?? 0) }

  /** Whether somebody who isn't let in any more may have the group's newest key: their admission was refused after they had been given it. */
  #heldByRefused(group: string, g: GroupEpochRegister): boolean {
    const members = this.#pending.get(group)
    if (members === undefined) return false
    const readers = new Set(this.#recipients(group).map(m => m.principalHex))
    return [...members].some(([id, epoch]) => !readers.has(id) && !this.#isNewer(g, epoch))
  }

  /**
   * Start a new epoch of every group this device may key that needs one: a declared group with no
   * epoch yet (an excluded creator could not key it), a stale group (a member left it), or one whose
   * current epoch a reader's `until` passed. Whether it started any. One rotation runs at a time: the
   * next starts from what the last one did. `inTurnOnly`: only what it is this device's turn to do (`#keyTurn`).
   */
  #rotateStale(inTurnOnly = false): Promise<boolean> {
    const run = inTurn(this.#rotating, async () => {
      const targets = this.#groupsToRotate().filter(group => !inTurnOnly || this.#keyTurn(this.#epochWork(group)) <= Date.now())
      if (targets.length > 0) await this.#startEpochs(targets)
      return targets.length > 0
    })
    this.#rotating = run
    return run
  }

  #rotating: Promise<unknown> = Promise.resolve()

  /** The groups `#rotateStale` would start a new epoch of now. */
  #groupsToRotate(): string[] {
    this.#followPending()
    const at = this.session.authority?.latest()
    if (at === undefined) return []
    const keyer = this.can('admit') || this.can('courier')
    // A writer may rekey stale or expired groups only (the log lets it heal a group a removed or
    // expired device reads), and any member those of its circles
    const may = (group: string): boolean => keyer || isCircle(group) || this.can('write')
    const groups = new Set<string>(at.registers.staleGroups)
    for (const group of at.registers.groups.keys()) if (this.#epochExpired(group, at)) groups.add(group)
    // The log says of nobody that they were refused, so only who may start a key at any time does it here
    for (const [group, g] of at.registers.groups) if ((keyer || isCircle(group)) && this.#heldByRefused(group, g)) groups.add(group)
    if (keyer) {
      for (const d of this.session.domains) {
        if (domainLabel(d) !== 'public' && !at.registers.groups.has(domainLabel(d))) groups.add(domainLabel(d))
      }
    }
    return [...groups].filter(group => may(group) && (at.registers.groups.has(group) ? this.#mayStart(group) : this.holdsGroup(group)))
  }

  /**
   * Whether this device is one that starts keys of a group: it reads it and has had a key of it. It need not have the newest one:
   * whoever started that may have given it to nobody, and the group would wait for them.
   */
  #mayStart(group: string): boolean { return this.holdsGroup(group) && this.session.getGroupKey(group) !== null }

  /** One authority fact starting the next epoch of `groups`, sealed to their entitled members. */
  async #startEpochs(groups: readonly string[], { removed = NO_ONE, before = [], added = NO_ONE, heir, ...rest }: {
    /** The keyring that takes this one's place in the same entry: every key this one holds goes to it with the entry. */
    readonly heir?: { readonly principalHex: PrincipalId; readonly wrapKeyHex: string }
    readonly removed?: ReadonlySet<string>
    readonly before?: readonly AuthorityAssertion[]
    readonly added?: ReadonlySet<string>
    readonly insteadOf?: string
    readonly shown?: ShownWithKeys
    readonly along?: readonly LogPrincipalIdentity[]
  } = {}): Promise<{ readonly sent: boolean }> {
    const at = this.session.authority!.latest()
    const assertions: AuthorityAssertion[] = [...before]
    const lockboxes: GroupLockbox[] = []
    const started: StartingEpochKey[] = []
    const ids: string[] = []
    for (const group of groups) {
      const g = at.registers.groups.get(group)
      const key = generateEpochKey()
      const recipients = this.#recipients(group, removed, null, added)
      const hidden = g !== undefined && (g.pseudonyms.get(g.currentEpoch)?.size ?? 0) > 0
      const to = recipients.map(r => ({ principalHex: r.principalHex, wrapKeyHex: at.registers.wrapKeys.get(r.principalHex)!, writes: this.session.authority!.writes(r.principalHex) }))
      // (the keyring that takes this one's place is no member yet: it gets what this one gets)
      if (heir !== undefined && !isCircle(group) && this.holdsGroup(group)) to.push({ ...heir, writes: this.session.authority!.writes(this.id) })
      // A pseudonym is a right to write without a name: only writers get one (a reader holding one
      // could write unseen), this device included when it may write
      const seeds = new Map(to.map(r => [r.principalHex, hidden && r.writes ? createPseudonym() : null]))
      const mine = seeds.get(this.id), own = mine !== undefined ? mine : hidden && this.session.authority!.writes(this.id) ? createPseudonym() : null
      // Whoever comes in by this very entry stands or falls with it
      const pending = recipients.filter(m => !added.has(m.principalHex) && !this.#finallyAdmitted(group, m.principalHex)).map(m => m.principalHex)
      const spec = groupEpoch(group, key, [...new Set([...seeds.values(), own])].flatMap(p => (p === null ? [] : [p.publicKey])))
      assertions.push({ relation: 'group_epoch', ...spec, ...(pending.length > 0 ? { pending } : {}) })
      for (const { principalHex, wrapKeyHex } of to) {
        const pseudonym = seeds.get(principalHex)
        const lockbox = await this.#seal(group, key, principalHex, wrapKeyHex, pseudonym?.seed)
        if (lockbox === null) continue
        lockboxes.push(lockbox)
        ids.push(owedKeyId(group, lockbox.epoch, principalHex, wrapKeyHex))
      }
      started.push({ group, key, ...(own !== null ? { pseudonymSeed: own.seed } : {}) })
    }
    // Its earlier keys go after the new ones: what doesn't fit the entry comes from whoever else holds them
    if (heir !== undefined) {
      for (const [group, g] of at.registers.groups) {
        if (isCircle(group) || !this.holdsGroup(group)) continue
        for (const epoch of g.epochs.keys()) {
          const held = this.session.getGroupKey(group, epoch)
          const lockbox = held === null ? null : await this.#seal(group, held.key, heir.principalHex, heir.wrapKeyHex)
          if (lockbox !== null) lockboxes.push(lockbox)
        }
      }
    }
    // The session holds each key from the fold that shows its epoch (never after: a reader would see
    // this device's own epoch without its key), and not at all when the fact is refused
    // The lockboxes go to the service with it: they are owed where it didn't get there
    for (const id of ids) this.#delivered.add(id)
    let sent = false
    try { ({ sent } = await this.#authority(assertions, { ...rest, lockboxes, epochKeys: started })) }
    finally { if (!sent) for (const id of ids) this.#delivered.delete(id) }
    return { sent }
  }

  /** Who waits for somebody to let them in, though a sign-in service of the log speaks for them: whoever wasn't given `read` by name, everybody, or nobody (null). */
  get approvesNewcomers(): 'unnamed' | 'every' | null {
    const regs = this.session.authority?.latest().registers
    return regs === undefined || rulesAsked(regs, ENTERS, '/').length === 0 ? null : entersNamed(regs) ? 'unnamed' : 'every'
  }

  /**
   * Let everybody wait who comes in by themselves, until somebody with `admit` lets them in (`approveJoin`): those whom nobody gave `read` by name, or `every` one; null: nobody waits any more.
   * It is the rule `approvedFirst`, and another `rule` about `enter` asks somebody else. With `every` the log takes no service's word, for a checkpoint neither, and the word of the
   * logs that this one goes by ages, unless their rule says already how fast (`setSource`).
   */
  async approveNewcomers(which: 'unnamed' | 'every' | null, options: DecidedOptions = {}): Promise<LogProposalResult | null> {
    const [last, ...more] = this.rules('/').filter(rule => rule.at === '/' && rule.to === undefined && rule.may.join() === ENTERS), ageless = which === 'every' ? this.sources().filter(s => s.age === null) : []
    const says: readonly AuthorityAssertion[] = [
      ...(which === null ? [] : [ruleStatement({ ...approvedFirst(which), ...(last === undefined ? {} : { instead: last.id }) })]),
      ...[...(which === null && last !== undefined ? [last] : []), ...more].map(({ id }) => ({ relation: 'end', id }) as const),
      ...await Promise.all(ageless.map(async ({ name }) => this.#sourceWith(name, { age: STRICT_AGE_MS }))),
    ]
    return says.length === 0 ? null : this.#say(says, options)
  }

  /**
   * The role anyone holds on the page (a grant to `ANYONE`, `@anyone`; `join({ open: true })` makes a device
   * known so it gets keys), or null when the page is not open.
   */
  get openRole(): string | null {
    return this.grants().find(g => g.subject === ANYONE && g.target === PAGE)?.role ?? null
  }

  /**
   * Open the page to anyone as `role` (`reader`, `writer`, ...), or close it (`null`): one grant to
   * `@anyone` replaces the last. Needs `admit` and the role's capabilities; closing rotates key groups.
   */
  async setOpenRole(role: string | null): Promise<void> {
    const held = this.grants().filter(g => g.subject === ANYONE && g.target === PAGE && g.role !== role)
    const assertions: AuthorityAssertion[] = held.map(g => ({ relation: 'revoke_grant', subject: g.subject, role: g.role, target: PAGE }))
    if (role !== null && !this.grants().some(g => g.subject === ANYONE && g.target === PAGE && g.role === role)) {
      assertions.push({ relation: 'grant', subject: ANYONE, role, target: PAGE })
    }
    if (assertions.length === 0) return
    await this.#authority(assertions)
    await this.#rotateStale()
    await this.#handOnKeys()
  }

  /** How much settled history the log's service keeps of what is at a place (`history_retention`), defaults filled in. */
  historyRetention(at: Place = '/'): Required<HistoryRetention> {
    const regs = this.session.authority?.latest().registers
    return regs === undefined ? { ...DEFAULT_HISTORY_RETENTION } : historyRetentionOf(regs, at)
  }

  /**
   * Set how much history the service keeps of what is at `at` and below (needs `govern` there): `{ keep: 'all' }` keeps every fact's
   * body; `{ keep: 'auto', minAgeMs?, minEntries? }` (the default) lets it drop old bodies a checkpoint covers; `null`: as the place above says.
   * A log that lets nobody in on a service's word keeps everything whatever this says.
   */
  async setHistoryRetention(retention: HistoryRetention | null, { at = '/' }: { readonly at?: Place } = {}): Promise<void> {
    await this.#authority([{ relation: 'history_retention', at, retention }])
  }

  /**
   * How much guests may write in the domain of `name` (`TopicLimits.guests`), defaults filled in. Each domain counts its own guests, and every device counts alike
   * (`spendGuest`). Who writes as a guest is a grant: `write` to `@signed-in` or `@anyone`, on the page
   * or a `topic:` (`grant`); a device that holds no write of its own then writes as a guest.
   */
  guestLimits(name = ROOT_TOPIC): GuestLimits {
    const registers = this.session.authority?.latest().registers
    return registers === undefined ? DEFAULT_GUEST_LIMITS : guestLimitsOf(registers, this.session.domainOf(name))
  }

  /** Set the limits for guests in the domain of `name` (needs `govern`), at most what the topic above it gives; `null`: those of the topic above, for the root the defaults. */
  async setGuestLimits(limits: Partial<GuestLimits> | null, name = ROOT_TOPIC): Promise<void> {
    await this.#authority([{ relation: 'settings', topic: this.session.domainOf(name), limits: { guests: limits } }])
  }

  /**
   * How many entries this device can still write as a guest in the domain of `name` now, and when the next window begins (`again`); null where it doesn't write as a
   * guest. A write past that waits here until then (`LogOperationInspection.pending`).
   */
  guestAllowance(name?: string): { readonly left: number; readonly again: number } | null {
    return this.session.guestAllowance(name)
  }

  /**
   * Let what is at the places `on` (`source`, `branch main`) change only with an approval that `ask.origin` asks for: another program or release there, another log behind a name,
   * and taking back what was written in its domain (docs/APPROVALS.md). Null ends it. It takes a passkey of the owner that signs for the log (`whoSigns`): that one is let in here, so it can do what it
   * approves. The same again takes in a passkey that came since. They are ordinary rules, met `together` and `from` one page: what another page gets signed counts for none of them. Where such a
   * rule stands, changing it takes an approval too (`approved`).
   */
  async askFirst(on: Place | readonly Place[], ask: AskedFirst | null, options: DecidedOptions = {}): Promise<LogProposalResult | null> {
    const { approvalChanges } = await import(/*! @chronolog-lazy */ './session-approvals.js'), { registers } = this.session.authority!.latest()
    const { lets, changes } = approvalChanges(registers, typeof on === 'string' ? [on] : on, ask)
    if (lets.length > 0) await this.#authority(lets)
    return changes.length === 0 ? null : this.#say(changes, options)
  }

  /**
   * Write as a guest of this sign-in (the host's attestation for this device's key and account,
   * as for `join`): later writes carry it while this device holds no write. `null`: write as anyone.
   */
  writeAsGuest(credential: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null): void {
    if (credential?.displayName !== undefined && !validDisplayName(credential.displayName)) {
      throw Object.assign(new Error('DISPLAY_NAME_INVALID'), { code: 'DISPLAY_NAME_INVALID' })
    }
    this.session.setGuestCredential(credential)
    this.#guestCredential = credential
  }

  #guestCredential: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null = null
  #joiningOpen: Promise<void> | undefined

  /**
   * On a page open to this device (a grant to `@anyone`, or to `@signed-in` with the sign-in it
   * writes under, gives it `write` on the page), its first write joins the page: the write is a
   * member's at once (replicas judge it so from the grants), and the join goes out beside it, never
   * ahead of it, so the device is listed with its keys from then on. No approval, no wait.
   */
  #joinOpenPage(): void {
    const at = this.session.authority?.latest()
    if (this.#joiningOpen !== undefined || at === undefined) return
    const cred = this.#guestCredential
    if (!pageOpensTo(this.#authorityGenesis, at.registers, this.id, cred?.accountId ?? null)) return
    const name = cred?.displayName !== undefined ? { displayName: cred.displayName } : {}
    this.#joiningOpen = this.join(cred !== null && !pageOpensTo(this.#authorityGenesis, at.registers, this.id, null)
      ? { accountId: cred.accountId, attestation: cred.attestation, ...name }
      : { open: true, ...name })
      .catch(() => undefined)
      .finally(() => { this.#joiningOpen = undefined })
  }

  /** The join a first write on an open page started, if one is under way (tests and shutdown await it). */
  get joining(): Promise<void> | undefined {
    return this.#joiningOpen
  }

  /** The questions others may ask of this log, by name: the page's roles, and what its owners declared. */
  audiences(): ReadonlyMap<string, AudienceQuestion> {
    const all = this.session.authority?.latest().registers.audiences ?? new Map<string, AudienceQuestion>()
    return new Map([...all].map(([name, { caps, target }]) => [name, { caps, target }]))
  }

  /**
   * Let others ask who holds all of `caps` on `target` (needs `govern`), or take the question back
   * (`null`). What a name asks is what everybody who relies on it relies on: declared anew for something
   * else, every right shown under it before ends. The page's roles ask for themselves.
   * One role or grant has to give all of `caps`: whoever has one by a group and another by a grant of their own is refused, though each alone holds.
   */
  async declareAudience(name: string, question: AudienceQuestion | null): Promise<void> {
    await this.#authority([{ relation: 'audience', name, question }])
  }

  /** Who is banned: `pid:<key id>` and `acct:<id>`. */
  banned(): ReadonlySet<string> {
    return this.session.authority?.latest().registers.banned ?? new Set()
  }

  /**
   * Ban a key (or its id) or an account (`acct:<id>`), or lift it: whoever it names holds nothing here,
   * joins no more and uses neither signals nor direct links. Needs `moderate` or `admit`, and every
   * capability the banned one holds, an account's with those of each of its devices not removed; the
   * creator is never banned. It keeps nobody out of a page that anyone may join or write to: who is
   * banned there comes back with a new key.
   */
  async ban(subject: string, banned = true): Promise<void> {
    await this.#authority([{ relation: 'ban', subject: subjectOf(subject), banned }])
  }

  /**
   * Withdraw facts (needs `moderate`): they never happened. Every device folds the domain again
   * without them, an administrator's device publishes a checkpoint without them at its next sync, and
   * the service hands out neither their bodies nor content only they declared, and never sequences
   * them again. Copies devices took before stay with them (docs/FINALITY.md#bans-and-withdrawal).
   * What was asked for `once` stays asked for: who tries again is told that it counted. That needs the entry on this device.
   * `topic` names the domain of facts this device does not hold (default: the log's only one).
   * Refused in a domain with an order (`AUTHORITY_WITHDRAW_ORDERED`): `hide` is for those.
   * A write of this device that nobody was given yet is taken back at once, and needs no right.
   */
  async withdraw(factIds: readonly string[], options: { readonly topic?: string } = {}): Promise<void> {
    const byDomain = new Map<string, Set<string>>()
    for (const id of factIds) {
      if (await this.session.takeBack(id)) continue
      const { domain, ids } = await this.#locateFact(id, options.topic)
      for (const each of ids) byDomain.set(domain, (byDomain.get(domain) ?? new Set()).add(each))
    }
    for (const [domain, ids] of byDomain) await this.#forget(domain, [...ids])
  }

  /**
   * Hide the content of settled facts of a domain with an order (needs `moderate`). Their ids, their
   * places in the order and what they did to the state stay, the same on every device: nobody takes a
   * final write out of an order. The service hands out neither their bodies nor content only they
   * declared, this device and its links pass them on no more, and `finalCommands` lists them with
   * `hidden: true` and no `input`. What the domain's program keeps of them in its state stays too: only
   * a command of the program takes that away. Copies devices took before stay with them.
   *
   * No program folds a fact without its body, so a device that never had one goes on from a
   * checkpoint past it: this device publishes one first if it may, else the next administrator's
   * device to sync does, and until then a new device waits there (`HISTORY_PRUNED`).
   */
  async hide(factIds: readonly string[], options: { readonly topic?: string } = {}): Promise<void> {
    const batches = new Map<string, { readonly domain: string; readonly height: number; readonly ids: Set<string> }>()
    for (const id of factIds) {
      const { domain, ids } = await this.#locateFact(id, options.topic)
      const height = await this.#settledHeight(domain, ids)
      const key = `${domain}\0${height}`
      const batch = batches.get(key) ?? { domain, height, ids: new Set() }
      for (const each of ids) batch.ids.add(each)
      batches.set(key, batch)
    }
    for (const domain of new Set([...batches.values()].map(b => b.domain))) {
      if (this.#signsStates() && !this.#allReplay()) await this.#tryCheckpoint(domain)
    }
    for (const { domain, height, ids } of batches.values()) await this.#forget(domain, [...ids], height)
  }

  /** One `withdraw` (`hide` with a height) for each `MAX_WITHDRAW_FACTS` of `ids`. */
  async #forget(domain: string, ids: readonly string[], height?: number): Promise<void> {
    const sorted = [...ids].sort()
    for (let i = 0; i < sorted.length; i += MAX_WITHDRAW_FACTS) {
      const some = sorted.slice(i, i + MAX_WITHDRAW_FACTS)
      const sealings = height === undefined ? this.session.withdrawnSealings(domain, some) : [], requests = height === undefined ? await this.session.withdrawnRequests(domain, some) : []
      await this.#authority([height === undefined ? { relation: 'withdraw', domain, factIds: some, ...(sealings.length > 0 ? { sealings } : {}), ...(requests.length > 0 ? { requests } : {}) } : { relation: 'hide', domain, height, factIds: some }])
    }
  }

  /** The domain of a fact with every id the log knows it by there. One this device lacks is in that of `topic`, or in the log's only one. */
  async #locateFact(factId: string, topic?: string): Promise<{ readonly domain: string; readonly ids: readonly string[] }> {
    await this.session.holdFact(factId)
    const held = this.session.heldAs(factId)
    if (held !== undefined) return held
    const { domains } = this.session, spec = topic === undefined ? domains.length === 1 ? domains[0] : undefined : this.session.peerDomain(this.session.domainOf(topic))
    if (spec === undefined) throw new Error(`FACT_NOT_HELD: ${factId}: name a topic of its domain`)
    // The service knows a sealed entry by an id only a device that holds it can tell
    if (domainLabel(spec) !== 'public') throw new Error(`FACT_NOT_HELD: ${factId} of the private domain ${spec.domain}`)
    return { domain: spec.domain, ids: [factId] }
  }

  /** The height that settled the fact known by `ids`: from the batches held here, else from the service's. */
  async #settledHeight(domain: string, ids: readonly string[]): Promise<number> {
    const height = this.session.settledHeight(domain, ids)
    if (height !== undefined) return height
    const host = this.session.host
    for (let after = 0; host !== null;) {
      const page = await host.certificatesAfter(this.logId, domain, after, this.session.reader(domain))
      for (const packed of page.certificates) {
        const { batch } = unpackCertificate(this.logId, domain, packed)
        if (batch.ids.some(id => ids.includes(id))) return batch.height
        after = Math.max(after, batch.height)
      }
      if (!page.more) break
    }
    throw new Error(`HIDE_NOT_SETTLED: no batch of ${domain} settled ${ids[0]!}`)
  }

  /**
   * Withdraw the facts this device holds by `subject`: a key (or its id) or `acct:<id>` (the account a
   * guest's credential names). Final facts always; with `provisional`, also those not final yet
   * (its current fold's), so an administrator undoes a vandal at once instead of after finality.
   * With `sinceMs`, only facts dated at or after it ("undo this guest's changes since T"). In a
   * domain with an order nothing is taken back: the content of what settled there is hidden (`hide`).
   * Returns the ids withdrawn and hidden. Pair with `ban` to stop more: a ban judges a fact at its own date, so a key
   * may still deliver facts dated before its ban until the signers have closed that time;
   * a sweep with `provisional` once the domain is final past the ban catches them, and none is taken any more (docs/FINALITY.md#bans-and-withdrawal).
   */
  async withdrawBy(subject: string, options: { readonly sinceMs?: number; readonly provisional?: boolean } = {}): Promise<readonly string[]> {
    const asked = { ...options }
    return (await import('./log-history.js')).withdrawBy(this, subjectOf(subject), asked)
  }

  /** Whether everybody who comes in reads the log from its start: nobody is let in on a service's word (`approveNewcomers`), so nobody takes one for a checkpoint. */
  #allReplay(): boolean {
    const regs = this.session.authority?.latest().registers
    return regs !== undefined && !entersNamed(regs)
  }

  /** The logs this one goes by for people's rights (docs/SHOWN.md §1), by name. */
  sources(): readonly LogSource[] {
    return [...this.session.authority?.latest().registers.sources ?? []].flatMap(([name, { record }]) => {
      const { rule, ended } = record as SourceRecord
      return rule.of[1] !== AUTHORITY_DOMAIN ? [] : { name, logId: rule.of[0], heardMs: heardOf(record), age: rule.age, ended }
    }).sort((a, b) => (a.name < b.name ? -1 : 1))
  }

  /**
   * Go by another log, and call it `name` here (docs/SHOWN.md). Without `domain` by its people: whoever is in its audience `writer` is in the group
   * `from:<name>/writer`. With one, by what stands in those of its `topics`, or in all: bindings can follow the releases there (`BindTopicParams.follows`).
   * `for` names a topic of this log: the programs of its domain get rows of it, which then keeps the source itself. Null: no longer, and whoever came in by it is out.
   * Where every device is approved, its word on people ages in 14 days, unless `age` says otherwise. `approved`: where something
   * that goes by it takes an approval (docs/APPROVALS.md).
   */
  async setSource(name: string, source: LogSourceRule | null, { for: topic = AUTHORITY_DOMAIN, approved }: { readonly for?: string; readonly approved?: Approver } = {}): Promise<void> {
    const reader = this.session.domainOf(topic), ours = reader === AUTHORITY_DOMAIN
    let said: Readonly<Record<string, unknown>> | null = null
    if (source !== null) {
      const { logId, domain = AUTHORITY_DOMAIN, topics, outcomes = false, ...rule } = source, people = domain === AUTHORITY_DOMAIN
      const { goesOnFrom, sourceValue } = await import('@chronolog/state-tree/shown'), from = ours ? null : goesOnFrom(this.session.getEngine(reader).getTopicState(SOURCE_TOPICS + name), [logId, domain])
      said = sourceValue(name, {
        of: [logId, domain], at: people ? [['seats'], ['audience'], ['registers']] : [...topics?.flatMap(topic => [['topic', topic], ['export', topic]]) ?? [['topic'], ['export']], ...outcomes ? [['history']] : []],
        need: null, who: null, sample: null, old: null, age: people && this.#allReplay() ? STRICT_AGE_MS : null, stronger: 'follow', from, ...rule,
      })
    }
    const { name: _, ...rule } = said ?? { name }
    await this.#authority([{ relation: 'source', name, ...(ours ? {} : { domain: reader }), rule: said === null ? null : rule }], approved === undefined ? undefined : { approved })
  }

  /** The bindings that follow a release line, and how it stands with each. */
  followedReleases(): readonly FollowedRelease[] {
    return [...this.session.authority?.latest().registers.bindings.values() ?? []].flatMap(binding => {
      const { topics, domain, follows } = binding, waits = this.#releasesWaiting.get(topics[0]!)
      if (follows === undefined) return []
      const { withdrawn = null, ...line } = follows
      return [{
        topics, domain, line, withdrawn, refused: this.session.refusedPrograms(domain).find(r => r.binding === binding)?.reason ?? null,
        waits: waits !== undefined && waits.seq > line.seq ? waits : null,
      }]
    })
  }
  /**
   * Of these, the ones that people should hear of and this device hasn't given out yet: the line took back what runs, a release couldn't take over the
   * state, or one waits for an administrator. Each is given once, whatever is opened again.
   */
  releaseNotices(): Promise<readonly FollowedRelease[]> {
    return this.#noticing = this.#noticing.catch(() => []).then(async () => {
      const now = this.followedReleases().flatMap(r => (r.withdrawn === null && r.refused === null && r.waits === null ? [] :
        [{ r, name: `${r.topics[0]!} ${r.waits?.seq ?? r.line.seq} ${r.withdrawn !== null ? 'withdrawn' : r.refused !== null ? 'refused' : 'waits'}` }]))
      if (now.length === 0) return []
      const key = `la/${this.logId}/release-notices`, raw = await this.#store.get(key), given = raw === null ? [] : JSON.parse(decodeUtf8(raw)) as string[]
      const fresh = now.filter(({ name }) => !given.includes(name))
      if (fresh.length > 0) await this.#store.put(key, utf8(JSON.stringify(now.map(({ name }) => name))))
      return fresh.map(({ r }) => r)
    })
  }
  #noticing: Promise<readonly FollowedRelease[]> = Promise.resolve([])
  /** By a binding's first topic. */
  readonly #releasesWaiting = new Map<string, { readonly seq: number; readonly needs: readonly string[] }>()

  /** What is said of a source with another rule: it goes on from the last step seen. */
  async #sourceWith(name: string, more: Partial<SourceRule>): Promise<AuthorityAssertion> {
    const { record } = this.session.authority!.latest().registers.sources.get(name)!, { rule, steps } = record as SourceRecord, { number, hash } = steps.at(-1)!
    const { name: _, ...said } = (await import('@chronolog/state-tree/shown')).sourceValue(name, { ...rule, from: number === 0 ? rule.from : { number, hash }, ...more })
    return { relation: 'source', name, rule: said }
  }

  /**
   * High-level builder for a `Shape::Balance` (`kind=5`) ZK `LogRef`: proves that the private
   * 16-byte fixed-width balance at `[...input.path, input.key]` in `input.domain` is `>= input.least`
   * without revealing `input.key` or the exact balance. Returns `null` if no signed root covers it yet.
   */
  async proveBalanceRef(input: ProveBalanceRefInput): Promise<LogRef | null> {
    return (await import('./log-refs.js')).proveBalanceRef(this, input)
  }

  /**
   * High-level builder for a `Shape::MapMessage` (`kind=4`) ZK `LogRef`: proves membership of a
   * private outbox row (`out/<receiver>/<rowId>`) and binds its dual-blind nullifier `mark` to
   * `(taker, [log, domain], ['out', receiver])` so it collides identically with open `applyOutbox`.
   */
  async proveOutboxRef(input: ProveOutboxRefInput): Promise<LogRef | null> {
    return (await import('./log-refs.js')).proveOutboxRef(this, input)
  }

  /**
   * Build a zero-knowledge `ShownWithKeys` anchored at `input.anchorPath` under the newest signed state
   * of the domain of `name`, automatically extracting `anchorWitness` and private `anchorSalt` (`docs/CROSS_DOMAIN.md §4`).
   */
  async showZk(name: string, input: ShowZkInput, options?: ShowRowsOptions): Promise<ShownWithKeys | null> {
    return (await import('./log-refs.js')).showZk(this, this.session.domainOf(name), input, options)
  }

  /**
   * Rows of this log for another one (docs/SHOWN.md), under the newest state that enough of its signers signed: this device's own where it signs states, or
   * the last one published. They go into a write there as `shown`. A row with an `entry` is about what came of that one: its `path` begins there, with `id` or
   * `parts`. Null while nothing signed can be shown, or a row that is to be taken, or an entry, doesn't stand there yet: a write counts for others once it is final.
   */
  async show(name: string, rows: readonly ShowRow[], options?: ShowRowsOptions): Promise<ShownWithKeys | null> {
    try { return await this.#showNewest(this.session.domainOf(name), rows, options) } catch (error) {
      if ((error as { code?: unknown }).code === 'SHOW_ROW_MISSING') return null
      throw error
    }
  }
  /**
   * Which program runs `topic`, for somebody outside this log (docs/SHOWN.md §8): they check it with `checkBinding` by the log's id alone. Null while the log's signers have not
   * signed the authority's newest state yet. Throws `UNKNOWN_TOPIC` if nothing is bound to that name; a topic that a command makes goes by its template (`account/*`).
   */
  async showBinding(topic: string): Promise<ShownBinding | null> {
    const { BindingRefused, bindingRows, checkBinding, SHOWN_BINDING_FORMAT } = await import('./shown-binding.js'), registers = this.session.authority?.latest().registers
    const bound = registers === undefined ? null : bindingRows(registers, topic)
    if (bound === null) throw Object.assign(new Error(`UNKNOWN_TOPIC: nothing is bound to ${topic}`), { code: 'UNKNOWN_TOPIC' })
    const shown = await this.show(AUTHORITY_DOMAIN, bound.rows)
    if (shown === null) return null
    const said: ShownBinding = { format: SHOWN_BINDING_FORMAT, topic, program: bound.program, shown }
    // The signed state can be of a time before the last change, when another program was bound
    try { checkBinding(said, { log: this.logId, topic }) } catch (error) { if (error instanceof BindingRefused) return null; throw error }
    return said
  }
  async #showNewest(domain: string, rows: readonly ShowRow[], options?: ShowRowsOptions): Promise<ShownWithKeys | null> {
    const { session } = this, { host } = session
    const shown = async (checkpoint: BootCheckpoint, hints: SignedState) => {
      try { await session.signedRoot(checkpoint, checkpoint.steps) } catch (error) { throwHostFault(error); return null }
      return session.showRows(checkpoint, hints, rows, options)
    }
    const made = this.#signsStates() ? await session.exportCheckpoint(domain) : null
    if (made !== null) {
      const { base } = made, now = `${base.stateRoot} ${base.cut.throughMs} ${session.authority!.latest().registers.signers.step.hash}`
      let own = this.#shown.get(domain)
      if (own?.now !== now) {
        const checkpoint = await session.signCheckpoint(base)
        if (checkpoint !== null) this.#shown.set(domain, own = { now, checkpoint })
      }
      const mine = own?.now === now ? await shown(own.checkpoint, base) : null
      if (mine !== null) return mine
      // Where it takes others too, they add their word at the service
      if (host !== null) await this.publishCheckpoint(domain)
    }
    const latest = await host?.getLatestCheckpoint(this.logId, domain, session.reader(domain)), bundle = latest && await this.#readBundle(latest, false)
    return latest && bundle ? shown(latest, decodeCheckpointBundle(bundle)) : null
  }
  /** What this device signed last of each domain to show it: the same state isn't signed twice. */
  readonly #shown = new Map<string, { readonly now: string; readonly checkpoint: BootCheckpoint }>()

  /**
   * The role approving a waiting device grants when neither the approver nor its invite names one
   * (`approveJoin`). Null: none, so an approved device holds only what its account and the page's
   * grants give it.
   */
  get defaultRole(): string | null {
    return this.session.authority?.latest().registers.defaultRole ?? null
  }

  /** Set the default role (needs `govern`). */
  async setDefaultRole(role: string | null): Promise<void> {
    await this.#authority([{ relation: 'default_role', role }])
  }

  /** Signed-in devices waiting for approval (the log requires it), oldest first. */
  joinRequests(): readonly (Omit<JoinRequest, 'role'> & { readonly principalHex: PrincipalId; readonly role: string | null })[] {
    const at = this.session.authority?.latest()
    if (at === undefined) return []
    return oldestFirst(at.registers.joinRequests, r => r.requestedAtMs).map(([principalHex, r]) => ({ principalHex, ...r, role: this.#requestedRole(r) }))
  }

  /**
   * Let a waiting device in, binding it to the account it signed in as: granting it `role` on the
   * page, else the role its request names (its invite's, else the page's `defaultRole`). `'inherit'`
   * grants none: the device holds whatever its account and the page's grants give it, now and later,
   * and nothing once they stop. A request with no role to grant is approved as `'inherit'`. Who is
   * let in reads the whole history (`admitMember`). Of a person who lost their devices and has nothing but a sign-in elsewhere (`signIn`), a new device takes the place of the
   * lost ones, which are out by the same act. Ask them before you say yes. `members()` names it with the one it `replaces`.
   */
  async approveJoin(principalHex: string, role?: string): Promise<void> {
    await (await devices()).approveJoin(this.#devicesDesk, principalOf(principalHex), role)
  }

  // Devices that only signed in (docs/AUTHORITY_MODEL.md §2.15)

  /** Whether only a sign-in says whose this device is. */
  #onlySignedIn(): boolean { return this.session.authority?.latest().registers.settledJoins.get(this.id) === false }

  /** What it needs, once the code that says so is here (`#cycle`). */
  #confirmNeeds(): ConfirmNeeds | null { return this.#deviceActs !== null && this.#onlySignedIn() ? this.#deviceActs.confirmNeeds(this.#devicesDesk, this.session.authority!.latest()) : null }
  #deviceActs: Awaited<ReturnType<typeof devices>> | null = null
  /** The code for `status.confirm` on its way: `sync` waits for it, the cycles don't. */
  #deviceActsComing: Promise<void> | null = null

  readonly #comparing: DeviceActsDesk['comparing'] = { now: null }
  get #devicesDesk(): DeviceActsDesk {
    return {
      app: this, genesis: this.#authorityGenesis, store: this.#store, comparing: this.#comparing, notOnSigners,
      regs: () => this.#signersDesk.regs(),
      keyTime: at => this.#keyTime(at),
      clock: () => this.#clock(),
      emitStatus: () => { this.#emitStatus() },
      authority: (assertions, options) => this.#authority(assertions, options),
      submitAs: (author, assertions) => this.#submitAs(author, assertions),
      refused: (code, reason) => new ChangeRefused(code, reason),
      letSignToo: id => this.#letSignToo(id),
      takesBack: (keyring, keep) => this.#takesBack(keyring, keep),
      goneBy: removal => this.#goneBy(removal),
      keyedWithout: keys => this.#keyedWithout(keys),
      startEpochs: (groups, change) => this.#startEpochs(groups, change),
      remove: (removal, added) => this.#remove(removal, added),
      requestedRole: request => this.#requestedRole(request),
      handOnKeys: () => this.#handOnKeys(),
      deliverKeys: to => this.#deliverKeys(to),
      expectReader: () => { this.#expectReader() },
      shouldSign: id => this.#shouldSign(id),
      signRights: () => this.#signRights(),
      syncSoon: () => { this.#kick(0) },
    }
  }

  /**
   * Say that a device is its person's: another one of this person's, or one of somebody this device may let in. For this device itself, `with` one of
   * their keys (a passkey, a recovery code), or without any: then it asks, and after the days it is confirmed, unless a device from before says no. Only
   * whoever set up neither passkey nor code can ask so, and only that way can `lost` name devices that go with the same step.
   * `status.confirm` says what this device can do here. Confirming a device that took the page over by the days ends that (`takenOver`).
   */
  async confirmDevice(principalHex: string = this.id, options: { readonly with?: OwnersKey; readonly lost?: readonly string[] } = {}): Promise<{ readonly confirmed: boolean; readonly waitsUntilMs: number | null }> {
    return (await devices()).confirmDevice(this.#devicesDesk, principalHex, options)
  }

  /**
   * The number to compare with the one that a device shows (`deviceNumbers`), before `confirmDevice` says that it is its person's: with the same on both it is the one
   * in front of them, and no key that somebody's service made up. Where they differ, say `deviceDiffers`. It takes both devices at once (`NUMBER_AWAY`).
   */
  async compareDevice(principalHex: string): Promise<string> {
    return (await devices()).compareDevice(this.#devicesDesk, principalHex)
  }

  /** The two numbers weren't the same: somebody may be in between, and no more numbers are shown here until a device was confirmed in another way. */
  async deviceDiffers(principalHex: string): Promise<void> { await (await devices()).compared(this.#devicesDesk, principalOf(principalHex), false) }

  /** On a device that waits to be confirmed (`status.confirm`), while its page says so: each number to show, with the device that asks for it. */
  async *deviceNumbers(options: { readonly signal?: AbortSignal } = {}): AsyncGenerator<{ readonly by: PrincipalId; readonly number: string }> {
    yield* (await deviceNumbersFile()).deviceNumbers(this, options)
  }

  /**
   * The devices that took this page over by their person's sign-in alone, while nobody from before has said yes to them: show it to everybody it is about.
   * A lost device that is out reads here what it can still do.
   */
  takenOver(): readonly TakenOver[] {
    const at = this.session.authority?.latest()
    return this.session.outside?.takenOver ?? (at === undefined ? [] : takenOver(at.registers, this.id))
  }

  /**
   * Take the page back from a device that took it over by a sign-in alone: with this one act that device and all that came by it are out, and those it put
   * out are in again. A key from before does it, however late, until one of them has confirmed that device.
   */
  async takeBack(): Promise<void> {
    const { back, out } = (await devices()).takeBackOf(this.takenOver())
    if (out.includes(this.id)) await this.#hear(await this.#atSomeHost(async () => (await this.session.entrance()).takeBack(back)))
    else await this.changeSigners(back.changes, { insteadOf: back.step })
  }

  // Who signs for the log (docs/AUTHORITY_MODEL.md §2.11)

  readonly #signersDesk: SignersDesk = {
    regs: () => {
      const at = this.session.authority?.latest()
      if (at === undefined) throw Object.assign(new Error('SESSION_NOT_SYNCED'), { code: 'SESSION_NOT_SYNCED' })
      return at.registers
    },
    submitAs: (author, assertions) => this.#submitAs(author, assertions),
  }

  /** Who signs for the log now: its last step, the owner's devices and proofs, and the lists of who signs what. */
  whoSigns(): WhoSigns {
    const regs = this.#signersDesk.regs()
    return { ...regs.signers, lists: regs.signerLists }
  }

  /** What somebody asked to change of who signs, the oldest first. The device or key that said nothing yet answers with `answerSigners`. */
  signersWaiting(): readonly SignersWaiting[] { return signersWaiting(this.#signersDesk.regs()) }

  /**
   * Ask to change who signs for the log, with this device or with `with`: a passkey, a recovery code, several of them, this device among them
   * where it says so. Two of the owner's three keys (passkey, code, more than half of the devices) do it at once. With one it holds from
   * `dueMs` on, by itself, unless a device and a key say no before. `insteadOf` names a step it is to take the place of, because somebody else made it.
   * Whoever lets voters go and leaves too few to close the time up to then names along where each domain goes on (`LogSession.endsWithout`); with `insteadOf` that
   * comes after it (`goOnWithout`).
   */
  async changeSigners(changes: readonly SignerChange[], options: { readonly with?: readonly OwnersKey[]; readonly insteadOf?: StepName } = {}): Promise<SignersAnswer> {
    return (await devices()).changeSigners(this.#devicesDesk, changes, options)
  }

  /**
   * Go on without voters who are off the page already and never closed the time up to that: nothing has become final since (`finality(domain).waitingOn`).
   * By the same keys as `changeSigners`. Null: the log doesn't wait for any of them.
   */
  async goOnWithout(options: { readonly with?: readonly OwnersKey[] } = {}): Promise<SignersAnswer | null> {
    return (await devices()).goOnWithout(this.#devicesDesk, options)
  }

  /** Say yes to something asked for (`signersWaiting`), or `no`, with this device or with `with`. */
  async answerSigners(ask: string, options: { readonly no?: boolean; readonly with?: readonly OwnersKey[] } = {}): Promise<SignersAnswer> {
    return (await devices()).answerSigners(this.#devicesDesk, ask, options)
  }

  /**
   * Ask that `device` (this one, if nothing is said) signs what the owner's devices sign. `proofs`: the passkey, the recovery code, or both, for
   * a new device in the dialog that lets it in. With both it signs at once, with one after the days.
   */
  async letSign(device: string = this.id, options: { readonly proofs?: readonly OwnersKey[] } = {}): Promise<SignersAnswer> {
    return (await devices()).letSign(this.#devicesDesk, principalOf(device), options.proofs)
  }

  /** Whoever lets an owner's device in asks along that it signs too. What doesn't come of it, that device asks for itself. */
  async #letSignToo(id: PrincipalId): Promise<void> {
    const regs = this.session.authority?.latest().registers
    if (regs === undefined || !(this.id in regs.signers.devices) || !this.#shouldSign(id)) return
    await this.letSign(id).catch(notOnSigners)
  }

  /** The step after which this device last asked for itself: once is enough, whatever came of it. */
  #askedAfter: string | null = null

  /** A device that governs and signs nothing asks to sign too, with its own key alone: somebody else has to say yes. */
  async #askToSign(): Promise<void> {
    const regs = this.session.authority?.latest().registers
    if (regs === undefined || this.#askedAfter === regs.signers.step.hash || !this.#shouldSign(this.id) || askedFor(regs, [letIn(regs, this.id)]) !== null) return
    const { hash } = regs.signers.step
    await this.letSign().catch(notOnSigners)
    this.#askedAfter = hash
  }

  /** Whether a device governs the log and is not one of those that sign. A group says itself who its devices are. */
  #shouldSign(id: PrincipalId): boolean {
    const at = this.session.authority!.latest(), regs = at.registers
    return regs.signers.need === null && !(id in regs.signers.devices) && !(id in regs.signers.proofs) && !regs.keyringScopes.has(id) &&
      capable(this.#authorityGenesis, regs, id, 'govern', PAGE, this.#keyTime(at))
  }

  /**
   * Let this waiting device in with a keyring its person enrolled (a recovery code, `enrollKeyring`), which
   * signs the approval. Where a rule asks others too it signs a proposal, or says yes to the one there is, as its
   * person's vote: not `applied` while they have to confirm (`approvalByProposal`).
   */
  async approveJoinWith(keyring: LogPrincipalIdentity): Promise<{ readonly applied: boolean }> {
    const { applied, standing } = await this.#atSomeHost(async () => (await this.session.entrance()).approveJoinWith(keyring))
    await this.#hear(standing)
    return { applied }
  }

  /**
   * Why a waiting device is not in yet, where a rule asks several to let it in: the account it signed
   * in as, and how many have to confirm still. Null where an admitter alone may approve. A device outside a
   * private log knows it from `status.standing`.
   */
  approvalByProposal(principalHex: string = this.id): ApprovalByProposal | null {
    const at = this.session.authority?.latest()
    return at === undefined ? null : approvalByProposal(at.registers, principalHex, this.id)
  }

  /** Decline a waiting device's request (needs `admit`). */
  async declineJoin(principalHex: string): Promise<void> {
    await this.#authority([{ relation: 'decline_join', principalHex }])
  }

  /** Say something of the authority. `insteadOf`: a change made here that came too late, which it says again. */
  async #authority(assertions: readonly AuthorityAssertion[], options: Omit<SubmitAuthorityOptions, 'authorTimeMs'> = {}): Promise<{ readonly factId: string; readonly sent: boolean }> {
    const res = await this.session.submitAuthority(assertions, options)
    if (!res.ok) throw refusalOf(res)
    // Linked members take their keys over the link, after the fact that commits them
    if (options.lockboxes !== undefined) this.#mesh?.pushLockboxes(options.lockboxes)
    // The service gave no answer: a sync hands it in like a write, and says it again to the links if it took too long meanwhile
    if (!res.sent) this.#kick(0)
    this.#emitStatus()
    return res
  }

  /** The same by another key: one this device holds, or a passkey in the approval window. */
  async #submitAs(author: OwnersKey, assertions: readonly AuthorityAssertion[]): Promise<AuthorityFactResult> {
    const res = await this.session.submitAuthorityAs(author, assertions)
    if (res.ok && !res.sent) this.#kick(0)
    return res
  }

  /**
   * Bind `topic` to a pinned module on-log (needs `bind`): a new topic starts from `initialState`. `topic` may be a list, whose topics are bound together, and `account/*` stands for
   * every topic of that name. A bound topic given no `initialState` (or its own) is upgraded through
   * `rebindTopic`: it keeps its state, nothing is submitted when it already runs the program, and a
   * rebind that lost a race is refused (`AUTHORITY_REBIND_STALE`). A bound topic given a different
   * `initialState` is replaced and reset by a raw `bind`. Every device folds the binding
   * from its receipt time: the topic then shows in read views and takes writes.
   */
  async bindTopic(params: Parameters<LogSession['bindTopic']>[0]): Promise<void> {
    const res = await this.session.bindTopic(params)
    if (!res.ok) throw refusalOf(res)
    this.#emitStatus()
  }

  /**
   * Give a topic a reducer of its own, or change, seal or hand on one that this member introduced (`LogSession.setReducer`, docs/TOPIC_TREE.md). `then`: commands
   * that go into the same write, such as the topic's first. The write is taken whole or not at all. With `settings` a new topic begins a domain of its own
   * first, as `begin` does, with what it says for all below it: `{}` where `game/*` says all of it, and otherwise at least an order or readers (needs `govern`). Refused
   * (`DOMAIN_NAME_TAKEN`) where there is a topic at or below its name already. A name that is a domain stays as it is.
   */
  async setReducer({ then = [], operationId, settings, ...params }: SetReducerParams & { readonly settings?: TopicOptions; readonly then?: readonly LogTopicUpdate[]; readonly operationId?: string }): Promise<LogOperation> {
    if (settings !== undefined && this.session.domainOf(params.topic) !== params.topic) await this.#authority(beginning(params.topic, settings))
    const { topic, command, input, content } = await this.session.reducerCommand(params)
    return this.submit({ updates: [{ topic, command, input }, ...then], content, ...(operationId === undefined ? {} : { operationId }) })
  }

  /**
   * Rebind a bound topic to another pinned program (`LogSession.rebindTopic`; needs `bind`): the
   * topic keeps its state and runs the new program from the fact's position on. Resolves
   * `{ submitted: false }` when the topic already runs it, so calling it on every open is safe;
   * throws with the refusal's `code` (`AUTHORITY_REBIND_STALE`, `AUTHORITY_REBIND_UNBOUND`,
   * `AUTHORITY_SEALED`, `AUTHORITY_UNAUTHORIZED`; `RuleAsksError` where others have to agree: `decided` asks them).
   */
  async rebindTopic(params: Parameters<LogSession['rebindTopic']>[0]): Promise<{ readonly submitted: boolean; readonly programHash: string }> {
    const res = await this.session.rebindTopic(params)
    if (!res.ok) throw refusalOf(res)
    if (res.submitted) this.#emitStatus()
    return { submitted: res.submitted, programHash: res.programHash }
  }

  // --- rules and decisions (docs/POWERS.md §2.3, §5) ---

  /**
   * Say how something is done at a place and below it: `may` names words and acts, and one of `ways` has to be met by whoever does them. `instead` puts it in the place of another.
   * Needs `govern` there. Where the rules in force ask others, it is proposed.
   *
   *     await app.rule({ at: 'games/7', may: ['govern'], ways: [agree({ of: ['acct:ann', 'acct:ben', 'acct:eve'], need: 2, waitMs: 86_400_000 }), 'above'] })
   *
   * Something that nobody can lift (no `ways`, or `fixed`) is written like any other: `ruleWarnings` tells it beforehand.
   */
  async rule(rule: RuleParams, options: DecidedOptions = {}): Promise<LogRuled> {
    const says = ruleStatement(rule), { done, proposal } = await this.#sayAs([says], options)
    return { id: rowIdOf(proposal?.proposalId ?? done!, 0), proposal, warnings: ruleWarnings(says) }
  }

  /** End a rule: it takes what the rule itself asks for, too. */
  endRule(id: RowId, options: DecidedOptions = {}): Promise<LogProposalResult | null> { return this.#say([{ relation: 'end', id }], options) }

  /** The rules in force on the way to a place, the nearest first. Without one all there are. */
  rules(at?: Place): readonly RuleRow[] {
    const regs = this.session.authority?.latest().registers
    return regs === undefined ? [] : at === undefined ? [...regs.rules.values()] : [...rulesOnTheWay(regs, at)].reverse()
  }

  /**
   * Whom somebody has to ask who does `held` (a word or an act) at a place by a power given there: each rule with its ways, who counts in them and how many it takes, and how long it waits.
   * `shortestWaitMs` is how soon anybody at all, from `/` down, can change who governs there or what runs there: what whoever joins is promised.
   */
  async whoDecides(held: Held, at: Place = '/'): Promise<WhoDecides> {
    const { registers, timeMs } = this.session.authority!.latest(), { votersOf } = await import('./authority-voters.js')
    return {
      shortestWaitMs: shortestWaitMs(registers, at),
      rules: rulesAsked(registers, held, at).map(({ id, at, may, ways, fixed }) => ({
        id, at, may, ...(fixed === undefined ? {} : { fixed }),
        ways: ways.map(way => {
          if (typeof way !== 'object') return { way }
          const people = votersOf(registers, { at }, way.agree, timeMs, this.id)
          return { way: 'agree' as const, agree: way.agree, people, need: fewest(decidingOf(way.agree, registers.signers.need ?? 1), people.length), waitMs: way.agree.waitMs ?? 0 }
        }),
      })),
    }
  }

  /**
   * Begin a domain at a name that has no topic yet, with what it says for all below it (needs `govern`, or `introduce` where `game/*` says all of it). One with `readers` of its own is private to
   * its own people: whoever was given something above has it there only if they govern there (`onlyHere`, in the same entry, so there is no moment without it). Leave that out with
   * `settings` by hand. `rules` go in the same entry, such as one about `govern`, by which the place governs itself from its first moment.
   */
  async begin(topic: string, { rules = [], ...settings }: TopicOptions & { readonly rules?: readonly Omit<Rule, 'at'>[] } = {}, options: DecidedOptions = {}): Promise<LogProposalResult | null> {
    if (this.session.domainOf(topic) === topic) throw Object.assign(new Error(`DOMAIN_NAME_TAKEN: ${topic} is a domain already`), { code: 'DOMAIN_NAME_TAKEN' })
    return this.#say([...beginning(topic, settings), ...rules.map(rule => ruleStatement({ ...rule, at: topic }))], options)
  }

  /**
   * Do `act`, or what the rules there ask for (`RuleAsksError`): where they are met `together` it is done again with the approval window, and otherwise it is proposed to whoever decides.
   * Resolves the proposal, or null once it is done. `act` is any call that changes the log's authority, and passes on what it gets:
   *
   *     await app.decided(how => app.bindTopic({ topic: 'games/7', module, ...how }), { approved: () => openApproval({ url, object }) })
   */
  async decided(act: (how: { readonly approved?: Approver }) => Promise<unknown>, { approved, ...options }: DecidedOptions = {}): Promise<LogProposalResult | null> {
    try { await act({}) } catch (err) {
      if (!asksRules(err)) throw err
      if (err.together === true && approved !== undefined) await act({ approved: typeof approved === 'function' ? approved() : approved })
      else {
        // What only signatures of one entry can meet is nothing to vote on: whoever called has to ask for them
        const regs = this.session.authority!.latest().registers, asked = err.rules.flatMap(id => regs.rules.get(id) ?? [])
        if (err.assertions.length === 0 || (err.together === true && !asked.every(rule => agreesOf(rule).some(({ together }) => together !== true)))) throw err
        return this.#propose(err.assertions, options, asked)
      }
    }
    return null
  }

  /** Say something of the authority, or ask for it (`decided`). */
  async #say(says: readonly AuthorityAssertion[], options: DecidedOptions = {}): Promise<LogProposalResult | null> { return (await this.#sayAs(says, options)).proposal }
  /** The same. `done`: the entry that says it, where nobody else had to agree. */
  async #sayAs(says: readonly AuthorityAssertion[], options: DecidedOptions): Promise<{ readonly done?: string; readonly proposal: LogProposalResult | null }> {
    let done: string | undefined
    const proposal = await this.decided(async how => { done = (await this.#authority(says, withApproval(how))).factId }, options)
    if (done === undefined) return { proposal }
    // It may leave key groups to rotate (who governs, a removed keyring), and new readers without keys
    await this.#rotateStale()
    await this.#handOnKeys()
    return { done, proposal }
  }

  /** Who confirms which person a device belongs to: whole keys. At first those its genesis names. */
  get issuers(): readonly string[] { return trusting(this.#authorityGenesis, this.session.authority!.latest().registers).trustedIssuers }

  /**
   * Say who confirms accounts from now on, in place of all there are (needs `govern`; where a rule asks others it is proposed). Whom one confirmed that is taken off
   * stays, unless `outFromMs`: then those are out who came since that time on its word alone.
   * Where an issuer's key was stolen, the log's signers take it off at once: `changeSigners([{ distrust: [principalOf(key)] }])`.
   */
  async setIssuers(issuers: readonly string[], { outFromMs, ...options }: { readonly outFromMs?: number } & DecidedOptions = {}): Promise<LogProposalResult | null> {
    return this.#say([{ relation: 'issuers', issuers: [...new Set(issuers)].sort(), ...(outFromMs === undefined ? {} : { outFromMs }) }], options)
  }

  /** Open proposals, oldest first: all, or those whose deciding place is `at`. */
  proposals({ at }: { readonly at?: Place } = {}): readonly LogProposal[] {
    const regs = this.session.authority?.latest().registers
    if (regs === undefined) return []
    return oldestFirst(regs.proposals, p => p.proposedAtMs).filter(([, p]) => at === undefined || p.at === at).map(([proposalId, p]) => ({ proposalId, ...p, ballots: p.ballots.map(ballot => ({
      ...ballot, yes: Math.max(0, ...ballot.rolls.map(roll => (typeof roll === 'number' ? 0 : tally(new Map(roll.flatMap(who => {
        const says = Object.hasOwn(p.voices, who) ? p.voices[who]!.says : undefined
        return says === undefined ? [] : [[voterName(this.logId, ballot.at, who), says] as const]
      }))).yes))),
    })) }))
  }

  /**
   * Ask for the agreement that statements take where they are made (as `RuleAsksError.assertions` has them; `decided` does it by itself). Whoever is in the log can ask. This device says yes
   * to it in each ballot where its person counts and voices stand in the authority. It is done once all ballots pass, and waits first as long as their rules say. `at`: whose rules shall
   * decide, if several could. Lapses at `expiresAtMs` (by default some days after the votes on it). `fallback`: those who stand by put themselves in the place of people who can't decide
   * any more, in the rule about `govern` at `/`; `assertions` is then empty.
   */
  async propose(assertions: readonly AuthorityAssertion[], options: ProposeOptions = {}): Promise<LogProposalResult> {
    return this.#propose(assertions, options, this.rules(options.at))
  }

  /** `rules`: those that may be asked, as far as anybody knows. */
  async #propose(assertions: readonly AuthorityAssertion[], { at, expiresAtMs, fallback, ...options }: ProposeOptions, rules: readonly RuleRow[]): Promise<LogProposalResult> {
    const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(16))), stands = fallback === true ? this.rules('/').map(fallbackOf).find(says => says !== null) ?? null : null
    const says = stands === null ? assertions : [stands], asked = rules.flatMap(agreesOf)
    const until = expiresAtMs ?? this.session.nowMs() + (fallback === true || asked.some(a => a.votes !== undefined) ? MAX_PROPOSAL_TTL_MS - 3_600_000
      : Math.min(MAX_PROPOSAL_TTL_MS - 3_600_000, PROPOSAL_TTL_MS + Math.max(0, ...asked.map(a => a.voteMs ?? 0))))
    await this.#authority([{ relation: 'propose', nonce, expiresAtMs: until, assertions: says, ...(at === undefined ? {} : { at }), ...(fallback === true ? { fallback } : {}) }], withApproval(options))
    return this.#proposalOutcome(proposalIdOf(this.logId, nonce, says))
  }

  /**
   * One's word on an open proposal: yes, no, abstain, or `{ for }` another voter's name (`voterOf`), whose word then counts for one's own too. A
   * person has one voice, which counts in each ballot where they do, and what they said last holds. It goes where the voices stand: into the log's authority, and into the domain that a
   * rule names for them (`Enough.votes`). `stop`: it isn't to be done though enough agreed, by whom a rule names for that.
   */
  async voice(proposalId: string, says: Says | 'stop', options: { readonly approved?: Approver } = {}): Promise<LogProposalResult> {
    const ballots = this.#proposal(proposalId)?.ballots ?? [], words: (() => Promise<unknown>)[] = []
    const elsewhere = says === 'stop' ? [] : ballots.flatMap(ballot => (ballot.passed === undefined ? this.#votesOf(ballot) : []))
    if (elsewhere.length === 0 || ballots.some(({ rolls }) => rolls.some(roll => typeof roll !== 'number'))) words.push(() => this.#authority([{ relation: 'voice', proposalId, says }], withApproval(options)))
    if (elsewhere.length > 0) {
      for (const { votes, vote, at, people } of elsewhere) {
        const topic = `${decisionTopic(votes, vote)}/${voiceShard(this.voterOf(at), people)}`
        words.push(() => this.#lands(this.submit({ updates: [{ topic, command: 'voice', input: { says: says as JsonValue } }], ...options })))
      }
    }
    // They may count in one of them and not in the others
    let refused: unknown, counted = false
    for (const word of words) {
      try { await word(); counted = true } catch (error) {
        if (!['AUTHORITY_UNAUTHORIZED', 'votes:no_voice'].includes(String((error as { readonly code?: unknown }).code))) throw error
        refused ??= error
      }
    }
    if (!counted) throw refused
    return this.#proposalOutcome(proposalId)
  }

  /** Stop what enough agreed to while it waits, if a rule names this device's person for that (`Enough.stop`). Decided again, the same people can't stop it again. */
  stop(proposalId: string, options: { readonly approved?: Approver } = {}): Promise<LogProposalResult> { return this.voice(proposalId, 'stop', options) }

  /** What somebody is called where voices of a place are counted: whom `voice(id, { for })` names. By default this device's person. Another place has another name for them. */
  voterOf(at: Place = '/', person: string = approverKey(this.session.authority!.latest().registers, this.id)): string { return voterName(this.logId, at, person) }

  /**
   * Go on with a proposal (any member): count the voices once the vote is over, show the authority what came of those in a domain of their own, and carry it out once
   * its wait is over. It does what can be done now; call it again for the rest. Voices of a domain of their own are shown once that domain's
   * state is final and signed: until then it resolves with nothing changed. `shown`: that row, as somebody else has it (`LogApplicationSession.show`). With another state than the one
   * by which a ballot passed, that has a different outcome or none, it stops the change: neither counts then.
   */
  async carryOut(proposalId: string, shown?: ShownWithKeys): Promise<LogProposalResult> {
    const p = this.#proposal(proposalId)
    const open = shown !== undefined ? [] : p?.ballots.flatMap(ballot => (ballot.passed === undefined ? this.#votesOf(ballot) : [])) ?? []
    // Counted elsewhere and waiting out its time: there is nothing to say yet, and whoever asks is told when
    const waits = shown === undefined && open.length === 0 && (p?.passed?.dueMs ?? 0) > this.session.nowMs() && p!.ballots.some(ballot => this.#votesOf(ballot).length > 0)
    if (waits) return this.#proposalOutcome(proposalId)
    if (open.length === 0) await this.#authority([{ relation: 'carry_out', proposalId }], shown === undefined ? {} : { shown })
    else {
      for (const { votes, vote } of open) {
        const topic = decisionTopic(votes, vote), counted = await this.query(topic, null).catch(() => null) as { readonly outcome?: string } | null
        if (counted?.outcome === undefined) await this.#lands(this.submit({ updates: [{ topic, command: 'count', input: null }] }))
        const row = await this.show(topic, [{ path: outcomePath(votes, vote), taker: null }])
        // The state that is signed may be from before the count
        if (row !== null) await this.#authority([{ relation: 'carry_out', proposalId }], { shown: row }).catch((error: unknown) => { if ((error as { code?: unknown }).code !== 'AUTHORITY_PROPOSAL_WAITS') throw error })
      }
    }
    return this.#proposalOutcome(proposalId)
  }

  /** Where the voices of a ballot stand that aren't in the authority. */
  #votesOf({ rule, rolls, vote, at }: ProposalRegister['ballots'][number]): readonly { readonly votes: string; readonly vote: string; readonly at: Place; readonly people: number }[] {
    const row = this.session.authority?.latest().registers.rules.get(rule)
    return row === undefined || vote === undefined ? [] : agreesOf(row).flatMap(({ votes }, way) => {
      const people = rolls[way]
      return votes === undefined || typeof people !== 'number' ? [] : [{ votes, vote, at, people }]
    })
  }

  async #lands(write: ReturnType<LogApplicationSession['submit']>): Promise<void> {
    const { outcome, rejectionCode, lacks } = await (await write).materialized()
    if (outcome !== 'accepted') throw Object.assign(new Error(rejectionCode ?? outcome), { code: rejectionCode ?? outcome, ...(lacks === undefined ? {} : { lacks }) })
  }
  #proposal(id: string): ProposalRegister | undefined { return this.session.authority?.latest().registers.proposals.get(id) }

  /** Withdraw a proposal this device's account made. */
  async withdrawProposal(proposalId: string): Promise<void> {
    await this.#authority([{ relation: 'withdraw_proposal', proposalId }])
  }

  async #proposalOutcome(proposalId: string): Promise<LogProposalResult> {
    const p = this.#proposal(proposalId), applied = p === undefined
    if (applied) {
      // What the proposal changed may leave key groups to rotate (a member removed, a rule written)
      await this.#rotateStale()
      await this.#handOnKeys()
    }
    const due = applied || p.ballots.some(({ passed }) => passed === undefined) ? null : (await import('./authority-decides.js')).dueMs(this.session.authority!.latest().registers, p)
    return { proposalId, applied, ...(due === null ? {} : { dueMs: due }) }
  }

  // --- guardian recovery ("trusted contacts"; see LogGuardiansConfig) ---

  /** The log's recovery guardians (null: none). */
  get guardians(): LogGuardians | null {
    const g = this.session.authority?.latest().registers.guardians ?? null
    if (g === null) return null
    return {
      threshold: g.threshold, keyringHex: g.keyringHex, delayMs: g.delayMs,
      ...(g.accountId !== undefined ? { accountId: g.accountId } : {}),
      ...(g.principalHex !== undefined ? { principalHex: g.principalHex } : {}), setAtMs: g.setAtMs,
      guardians: g.guardians.map(x => ({ principalHex: x.principalHex, shareIndex: x.shareIndex, ...(x.label !== undefined ? { label: x.label } : {}) })),
    }
  }

  /**
   * Name the guardians who can together recover this device's identity onto a new device (its
   * account, which then holds what the account holds; a key without one hands its grants on),
   * replacing any earlier set (whose keyring is removed and whose key groups rotate), or clear them
   * (`null`). Needs `govern`; where a rule asks others it is proposed (resolves the proposal).
   * A fresh recovery secret derives a keyring member that is sealed every epoch's keys from now on;
   * each guardian gets one Shamir share of the secret, sealed to its wrap key.
   */
  async setGuardians(setup: LogGuardiansSetup | null): Promise<LogProposalResult | null> {
    let assertion: AuthorityAssertion
    if (setup === null) {
      assertion = { relation: 'guardians', guardians: null }
    } else {
      const { createGuardians } = await import('./recovery-shares.js')
      assertion = { relation: 'guardians', guardians: await createGuardians({ logId: this.logId, guardians: setup.guardians, threshold: setup.threshold, delayMs: setup.delayMs ?? DEFAULT_RECOVERY_DELAY_MS }) }
    }
    // The replaced keyring held the current keys: `#say` rotates them, and the new one gets every epoch's keys
    return this.#say([assertion], setup?.expiresAtMs !== undefined ? { expiresAtMs: setup.expiresAtMs } : {})
  }

  /** Pending recovery requests, oldest first: a live device of the account sees them and can cancel one. */
  recoveryRequests(): readonly LogRecoveryRequest[] {
    const regs = this.session.authority?.latest().registers
    const g = regs?.guardians ?? null
    if (regs === undefined || g === null) return []
    return oldestFirst(regs.recoveryRequests, r => r.requestedAtMs).map(([principalHex, r]) => ({
      principalHex, ...(r.label !== undefined ? { label: r.label } : {}), requestedAtMs: r.requestedAtMs,
      readyAtMs: r.requestedAtMs + g.delayMs, shares: recoveryShareCount(g, r), threshold: g.threshold,
    }))
  }

  /** This device's side of the numbers it compares with the guardians (`RecoveryNumbers`). */
  async #ownNumbers(): Promise<RecoveryNumbers> { return new (await import('./log-recovery.js')).RecoveryNumbers({ store: this.#store, logId: this.logId, identity: this.session.identity }) }

  /** Ask the log's guardians to recover its recovery role onto this device (`LogEntrance.requestRecovery`). */
  async requestRecovery(options: { readonly label?: string; readonly attestation?: JoinAttestation } = {}): Promise<{ readonly code: string; readonly readyAtMs: number }> {
    const { standing, ...res } = await this.#atSomeHost(async () => (await this.session.entrance()).requestRecovery({ ...options, numbers: await this.#ownNumbers() }))
    await this.#hear(standing)
    return res
  }

  /** The four digits each guardian that has begun to answer compares with this device (`LogEntrance.recoveryNumbers`). Ask again while the request is shown. */
  async recoveryNumbers(): Promise<readonly RecoveryNumber[]> { return this.#atSomeHost(async () => (await this.session.entrance()).recoveryNumbers(await this.#ownNumbers())) }

  /** Cancel a pending recovery request (an admitter, a device of the recovered account, or the requesting device). */
  async cancelRecovery(requestDeviceHex: string): Promise<void> {
    await this.#authority([{ relation: 'cancel_recovery', principalHex: requestDeviceHex }])
  }

  /**
   * On the requesting device, once at least the threshold of guardians answered: take the guarded
   * identity (`LogEntrance.completeRecovery`), then every key sealed to the keyring its shares derive. No other
   * member needs to be online. `role`: the page role the device holds now (`pageRoleOf`).
   * Optional `onKeyring` runs in-memory after keys are adopted and synced, before the keyring is wiped.
   */
  async completeRecovery(options?: { readonly onKeyring?: (keyring: LogPrincipalIdentity) => Promise<void> | void }): Promise<{ readonly role: string | null; readonly keys: number }> {
    const keyring = await this.#atSomeHost(async () => (await this.session.entrance()).completeRecovery())
    try {
      await this.#boot()
      const keys = await this.session.adoptGroupKeys(keyring)
      await this.sync()
      if (options?.onKeyring) await options.onKeyring(keyring)
      return { role: pageRoleOf(this.#authorityGenesis, this.session.authority!.latest().registers, this.id), keys }
    } finally {
      keyring.signingSeed.fill(0)
      keyring.wrapSecretKey.fill(0)
    }
  }

  /** Boot from the host once, for a device that is not a member yet. */
  async #boot(): Promise<void> {
    if (!this.#needsBoot) return
    await this.#bootFromHost()
    this.#needsBoot = false
  }

  /**
   * Boot from the host, starting each empty domain it can read from the answer's checkpoint
   * (every boot of the application does: a joining device's first one included).
   */
  #lastBootAtMs = 0
  #pendingJoinBoot: BootResponse | undefined = undefined
  #keepBoxlessOnce = false

  #bootFromHost(): ReturnType<LogSession['bootFromHost']> {
    const authenticated = this.#openOptions.bootAuthenticated !== false || this.isMember() || !isOpen(this.genesis)
    const preloadedBoot = this.#pendingJoinBoot
    this.#pendingJoinBoot = undefined
    return this.session.bootFromHost({
      authenticated,
      ...(preloadedBoot !== undefined ? { preloadedBoot } : {}),
      ...(this.#checkpointTrust === 'none'
        ? { checkpoints: false, beforeCatchUp: async response => { this.#hints?.bootAnswer(response) } }
        : {
            pictures: this.#openOptions.onPictures !== undefined,
            beforeAuthorityCatchUp: async response => {
              const cp = response.bestCheckpoints[AUTHORITY_DOMAIN]
              if (!cp?.bundle || this.session.checkpointBaseOf(AUTHORITY_DOMAIN) !== undefined) return
              try {
                const bundle = await this.#readBundle(cp, false)
                if (bundle === null) return
                await this.#installCheckpointCandidates([{ checkpoint: cp, bundle }])
              } catch { /* Fall back cleanly to full authority replay */ }
            },
            beforeCatchUp: response => { this.#hints?.bootAnswer(response); return this.#startFromBootCheckpoints(response) },
          }),
    })
      .then(answer => {
        // The service answered: its checkpoints were tried, the held domains read on from it
        this.#serviceAnswered = true
        this.#lastBootAtMs = Date.now()
        this.#due.drop('service')
        return answer
      }, (error: unknown) => {
        // The service did not answer: linked peers may offer the checkpoints
        this.#bootFailed = true
        this.#startFromPeers()
        throw error
      })
  }

  // ── Checkpoints from peers (docs/FINALITY.md, "Checkpoints from peers") ──

  /** A boot failed since open (the service did not answer it). */
  #bootFailed = false
  /** A boot answered since open. */
  #serviceAnswered = false
  /** The service did not answer within `checkpoints.serviceWaitMs` of open. */
  #serviceWaitOver = false
  #peerRun: Promise<void> | null = null
  #peerAgain = false
  /** Checkpoints peers offered, by domain, kept for a retry once the authority reaches their cuts (their nodes are in the CAS). */
  readonly #peerOffers = new Map<string, BootCheckpoint[]>()
  /** A peer's checkpoint waits for the authority's final prefix to reach its cut: try again when the authority moves. */
  #peerWaitsForAuthority = false

  /**
   * Start each empty domain from a linked peer's checkpoint while the service does not answer, and
   * release the held domains once the wait for the service is over: called when a link attaches,
   * when a boot fails, when the wait ends, when a link brings a key, and when the authority moves
   * under a waiting checkpoint.
   */
  #watchPeerCheckpoints(): void {
    if (this.#checkpointTrust === 'none' || !this.session.peerDomains().some(spec => this.session.heldForCheckpoint(spec.domain))) return
    this.#due.in('service', this.#checkpointServiceWaitMs, () => {
      if (this.#serviceAnswered) return
      this.#serviceWaitOver = true
      this.#startFromPeers()
    })
    const offs = [
      this.session.onPeerSource(() => this.#startFromPeers()),
      // A key a link brought makes a held private domain readable
      this.session.onPeerKeys(() => this.#startFromPeers()),
      this.session.onPeerFacts(event => { if (event.domain === AUTHORITY_DOMAIN && this.#peerWaitsForAuthority) this.#startFromPeers() }),
      this.session.onEvidence(domains => { if (domains.includes(AUTHORITY_DOMAIN) && this.#peerWaitsForAuthority) this.#startFromPeers() }),
    ]
    this.signal.addEventListener('abort', () => { for (const off of offs) off() }, { once: true })
  }

  /** Held domains this device reads now that hold nothing yet. */
  #heldReadable(): string[] {
    return this.session.peerDomains().map(spec => spec.domain).filter(d =>
      this.session.heldForCheckpoint(d) && this.#readable(d) && this.session.checkpointBaseOf(d) === undefined)
  }

  /** Whether the service is not answering: no host, offline, a failed boot, or no answer within the wait. */
  #serviceOut(): boolean {
    return this.session.host === null || !this.session.online || this.#bootFailed || this.#serviceWaitOver
  }

  #startFromPeers(): void {
    if (this.#closed || this.#checkpointTrust === 'none' || !this.#serviceOut() || this.#heldReadable().length === 0) return
    if (this.#peerRun !== null) { this.#peerAgain = true; return }
    this.#peerRun = this.#startFromPeersNow().catch(() => undefined).finally(() => {
      this.#peerRun = null
      if (this.#peerAgain) { this.#peerAgain = false; this.#startFromPeers() }
    })
  }

  async #startFromPeersNow(): Promise<void> {
    const sources = this.session.checkpointPeers()
    // No link: nothing can arrive, so the domains stay held until a link or the service comes
    if (sources.length === 0) return
    // The authority first: a checkpoint is checked against the authority's final prefix at its cut
    let settleTimer: ReturnType<typeof setTimeout> | undefined
    await Promise.race([
      Promise.all(sources.map(source => source.settled().catch(() => undefined))),
      new Promise<void>(resolve => { settleTimer = setTimeout(resolve, PEER_CHECKPOINT_SETTLE_MS) }),
    ])
    clearTimeout(settleTimer)
    this.#peerWaitsForAuthority = false
    // What it only votes on, it needs no state for
    const released = this.session.peerDomains().map(spec => spec.domain).filter(d => this.session.heldForCheckpoint(d) && !this.#readable(d) && this.#takes(d))
    await Promise.all(this.#heldReadable().map(async domain => {
      let offers = this.#peerOffers.get(domain)
      if (offers === undefined) {
        const answers = await Promise.all(sources.map(source => source.fetchCheckpoint(domain, { signal: this.signal }).catch(() => null)))
        // Newest first; one checkpoint offered by several peers is tried once
        const byRoot = new Map<string, BootCheckpoint>()
        for (const cp of answers) {
          const root = cp === null ? null : rootNamed(cp.votes), key = root === null ? '' : `${root.cut.throughMs}:${root.cut.authorityMs}:${root.stateRoot}`
          if (root !== null && !byRoot.has(key)) byRoot.set(key, cp!)
        }
        offers = [...byRoot.values()].sort((a, b) => b.throughMs - a.throughMs)
        if (offers.length > 0) this.#peerOffers.set(domain, offers)
      }
      let installed = false
      let waits = false
      for (const checkpoint of offers) {
        if (this.#closed || !this.session.heldForCheckpoint(domain) || this.session.checkpointBaseOf(domain) !== undefined) break
        // The bundle from this device's own store: its nodes came with the offer, checked against their hashes
        const bundle = await this.#readBundle(checkpoint, true)
        if (bundle === null) { this.checkpointNotes.set(domain, 'CHECKPOINT_BUNDLE_UNAVAILABLE'); continue }
        const res = await this.#installCheckpointCandidates([{ checkpoint, bundle }])
        if (res.installed.includes(domain)) { installed = true; break }
        if (res.refused.some(r => r.reason === 'CHECKPOINT_AUTHORITY_AHEAD')) waits = true
      }
      if (installed) {
        // The service is asked by a boot where to go on from there: a pull would read the domain from its first entry
        this.#needsBoot = true
        this.#peerOffers.delete(domain)
        released.push(domain)
      } else if (waits) {
        // The authority has not reached the cut yet: held, tried again as it moves
        this.#peerWaitsForAuthority = true
      } else if (this.#serviceWaitOver || this.session.host === null) {
        // Nothing to start from here, and the service did not answer in time: read the domain from the peers
        this.#peerOffers.delete(domain)
        released.push(domain)
      }
    }))
    for (const domain of released) {
      this.session.holdForCheckpoint(domain, false)
      this.#mesh?.reconcileDomain(domain)
    }
    if (released.length > 0) this.#emitStatus()
  }

  /**
   * A checkpoint's bundle: its hints in order, read as content of the log (a private domain's
   * opened with the group's key), while what goes along and isn't here yet is fetched in one go.
   * `localOnly`: from this device's store alone (a peer's offer, whose nodes came with it); else
   * fetched from the service where missing. Null when one of the hints is missing.
   */
  async #readBundle(checkpoint: BootCheckpoint, localOnly: boolean): Promise<Uint8Array | null> {
    if (checkpoint.bundle === undefined) return null
    const partConcurrency = 6
    const parts: Uint8Array[] = []
    const { refs } = checkpoint.bundle
    this.#readingCheckpoints += 1
    const along = localOnly ? null : this.session.fetchCheckpointParts(checkpoint.bundle)
    try {
      for (let i = 0; i < refs.length; i += partConcurrency) {
        // Drain the wave before leaving checkpoint read scope, even on failure. Inspect in the order
        // they are named so the bundle and the first diagnostic are independent of network timing.
        const wave = await Promise.allSettled(refs.slice(i, i + partConcurrency).map(ref => localOnly
          ? this.#contentStore().then(store => store.get(ref as BlobReference, { localOnly: true })).catch(() => null)
          : this.content.get(ref as BlobReference)))
        for (const part of wave) {
          if (part.status === 'rejected') throw part.reason
          if (part.value === null) return null
          parts.push(part.value)
        }
      }
    } finally {
      this.#readingCheckpoints -= 1
    }
    await along
    return concatParts(parts)
  }

  /** Install checkpoint candidates (`LogSession.installCheckpoints`) and note what came of each domain. */
  async #installCheckpointCandidates(candidates: readonly { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }[], over?: { readonly rebase: ReadonlySet<string>; readonly response: BootResponse }) {
    const res = await this.session.installCheckpoints(candidates, over)
    for (const r of res.refused) {
      // Another round had installed this one, or a later one, meanwhile: the domain starts from it
      const has = this.session.checkpointBaseOf(r.domain)?.throughMs
      if (r.reason === 'CHECKPOINT_DOMAIN_NOT_EMPTY' && has !== undefined && candidates.some(({ checkpoint }) => checkpoint.domain === r.domain && checkpoint.throughMs <= has)) { this.checkpointNotes.delete(r.domain); continue }
      this.checkpointNotes.set(r.domain, r.reason)
      perfCount(`session.checkpoint.refused:${r.reason.split(':')[0]}`)
    }
    perfCount('session.checkpoint.installed', res.installed.length)
    for (const d of res.installed) {
      this.checkpointNotes.delete(d)
      const base = this.session.checkpointBaseOf(d)
      if (base !== undefined) this.#noteCheckpoint(d, { throughMs: base.throughMs, covers: base.entryCount, settled: base.entryCount, withdrawn: base.withdrawn, atMs: this.#clock() })
    }
    return res
  }

  /** Whether this device reads `domain` now: a public domain, or one whose group key it holds. */
  #readable(domain: string): boolean {
    const spec = this.session.peerDomain(domain)
    return spec !== undefined && (domainLabel(spec) === 'public' || this.session.getGroupKey(domainLabel(spec)) !== null)
  }

  /** Whether it takes its entries: to read them, or to vote on them as they are sealed. */
  #takes(domain: string): boolean { return this.#readable(domain) || this.session.votesOnDomain(domain) }

  /**
   * Hold every empty domain for its checkpoint (`LogSession.holdForCheckpoint`): a device that
   * holds nothing of a domain starts it from the newest trusted checkpoint, never from what a peer
   * or a pull hands it first. Released once a boot tried the checkpoint with the domain readable.
   */
  #holdEmptyDomains(): void {
    if (this.#checkpointTrust === 'none') return
    const hold = (domain: string): void => {
      if (!this.session.holdsFacts(domain) && this.session.checkpointBaseOf(domain) === undefined) { this.session.holdForCheckpoint(domain, true); perfCount('session.checkpoint.held') }
    }
    for (const { domain } of this.session.peerDomains()) hold(domain)
    // One that the log began later shows with the rules, while the others still wait for theirs
    this.signal.addEventListener('abort', this.session.onDomain(domain => {
      if (!this.session.domains.some(d => this.session.heldForCheckpoint(d.domain))) return
      hold(domain)
      this.#startFromPeers()
    }), { once: true })
  }

  /** A domain held for its checkpoint that this device reads now (its key arrived): boot again to try it. */
  #checkpointDue(): boolean {
    // One reading now: what it leaves held is tried once it ends
    if (this.#checkpointRun !== null) return false
    for (const spec of this.session.peerDomains()) {
      // (What a held domain holds is what this device wrote meanwhile, after any checkpoint's cut)
      if (!this.session.heldForCheckpoint(spec.domain)) continue
      if (this.#takes(spec.domain)) { perfCount('session.checkpoint.due'); return true }
    }
    return false
  }

  /**
   * Admit a device and grant it `role` on the page (needs `admit` and every capability of the role:
   * an admin may make admins, only an owner makes owners). `role: null` admits the key with no grant
   * of its own: it holds what its account and the page's grants give it. A member who may read reads
   * everything written since the log began, in private domains too: for one who must not, start a new log.
   */
  async admitMember(params: { readonly principalHex: string; readonly role: string | null; readonly accountId?: string; readonly keyringScope?: string; readonly wrapKeyHex?: string }): Promise<void> {
    await this.#authority([
      // A keyring kept elsewhere (`keyringScope`, its wrap key below) is admitted as its own key, under no account
      ...(params.keyringScope !== undefined ? admitKeyringAs(params.principalHex, params.role, params.keyringScope) : admitAs(params.principalHex, params.role, params.accountId)),
      // A member that is not online (a keyring kept elsewhere): its wrap key in the same fact
      ...(params.wrapKeyHex !== undefined ? [{ relation: 'member_wrap_key' as const, principalHex: params.principalHex, wrapKeyHex: params.wrapKeyHex }] : []),
    ])
    await this.#handOnKeys()
    await this.#letSignToo(principalOf(params.principalHex))
  }

  /**
   * Let in a key that works for a person (this device's own, unless `worksFor` names somebody else) and is none of their devices: an agent, or
   * an app on another page. It does what `grants` say (on the whole page, where they name no target) and never more than the person may, and
   * nothing is added later. Their own devices let it in, and take it back with `removeDevice`; for others it takes whoever may let people in.
   * `page` is the address of the page it is for. `members()` shows it with `worksFor`.
   */
  async admitLimited(params: {
    readonly principalHex: string; readonly grants: readonly { readonly role: string; readonly target?: string; readonly untilMs?: number }[]
    readonly page?: string; readonly worksFor?: string; readonly wrapKeyHex?: string; readonly hostKeyHex?: string
  }): Promise<void> {
    const { principalHex, page, wrapKeyHex, hostKeyHex } = params, worksFor = params.worksFor ?? this.session.authority?.latest().registers.accounts.get(this.id)
    if (worksFor === undefined) throw Object.assign(new Error('LIMITED_KEY_FOR_NOBODY: this device acts for no account'), { code: 'LIMITED_KEY_FOR_NOBODY' })
    await this.#authority([
      { relation: 'admit', principalHex, worksFor, ...(page !== undefined ? { page } : {}), ...(hostKeyHex !== undefined ? { hostKeyHex } : {}) },
      ...params.grants.map(({ role, target = PAGE, untilMs }) => ({ relation: 'grant' as const, subject: deviceSubjectOf(principalHex), role, target, ...(untilMs !== undefined ? { untilMs } : {}) })),
      ...(wrapKeyHex !== undefined ? [{ relation: 'member_wrap_key' as const, principalHex, wrapKeyHex }] : []),
    ])
    await this.#handOnKeys()
  }

  /** The jobs of this log: who answers for each, the key that does it now, and whose offers wait for `setResponsible`. */
  jobs(): readonly { readonly job: string; readonly person: string | null; readonly principalHex: PrincipalId | null; readonly waiting: readonly { readonly person: string; readonly principalHex: PrincipalId }[] }[] {
    const regs = this.session.authority?.latest().registers
    if (regs === undefined) return []
    const jobs = new Map([...regs.worksFor].flatMap(([subject, w]) => (subject.startsWith('acct:') && !regs.removedPeople.has(subject.slice(5)) ? [[subject.slice(5), w.person ?? null] as const] : [])))
    const keys = new Map([...regs.accounts].flatMap(([key, account]) => (jobs.has(account) && !regs.revoked.has(key) ? [[account, key] as const] : [])))
    const waiting = [...regs.acceptedKeys].map(([key, whole]) => { const [job, person] = key.split('\u0000') as [string, string]; return { job, person, principalHex: principalOf(whole) } })
    return [...new Set([...jobs.keys(), ...waiting.map(w => w.job)])].sort()
      .map(job => ({ job, person: jobs.get(job) ?? null, principalHex: keys.get(job) ?? null, waiting: waiting.filter(w => w.job === job).map(({ person, principalHex }) => ({ person, principalHex })) }))
  }

  /**
   * Say who answers for a job from now on (needs `admit`), or that nobody does; a new name makes a new job. It may do what is granted to its
   * account (`acct:<job>`), and never more than that person. Its key ends, and it rests until they accept (`acceptJob`); where they did
   * before, their key takes over at once. Asked again for the same person, it lets in the key that waits. `removePerson(job)` ends it for good.
   */
  async setResponsible(job: string, person: string | null): Promise<void> {
    const say: AuthorityAssertion = { relation: 'responsible', job, ...(person !== null ? { person } : {}) }
    await (this.session.authority !== null && this.#takesOut(say).length > 0 ? this.#remove(say) : this.#authority([say]))
    await this.#handOnKeys()
  }

  /**
   * Take a job on, or give it another key: `offer` comes from whoever holds the new key (`offerForJob`). It works from now on where this
   * person answers for the job, and otherwise once they do; where each device is approved, whoever may do that confirms with `setResponsible`.
   */
  async acceptJob(job: string, offer: { readonly keyHex: string; readonly signatureHex: string }): Promise<void> {
    const say: AuthorityAssertion = { relation: 'accept', job, ...offer }
    await (this.session.authority !== null && this.#takesOut(say).length > 0 ? this.#remove(say) : this.#authority([say]))
    await this.#handOnKeys()
  }

  /**
   * Remove a device and start the next epoch of every key group in the same fact, sealed to every
   * remaining member whose wrap key is on-log: the removed device reads nothing written after.
   * A person removes their own devices with no further right. One that came in through a keyring after this
   * device (`LogMember.returned`) goes only by that keyring, or by a device that came in through it as late
   * (`AUTHORITY_DEVICE_RETURNED`). A keyring is taken back (`revokeKeyring`).
   *
   * The service refuses what the device signs from now on. Other pages, and devices that were away, refuse it from
   * `refusedFromMs` on, once a step has taken it off the lists. This device and `proofs` ask for that: with passkey and code it is now,
   * and with one of them after the days, by itself. Null: these keys are not enough, and somebody else has to say yes (`signersWaiting`).
   * Asked again for a device that is gone already, it does what is left.
   */
  async removeDevice(principalHex: string, options: RemovalOptions = {}): Promise<Removed> {
    return (await devices()).removeDevice(this.#devicesDesk, principalOf(principalHex), options)
  }

  /**
   * Take a person off the page: all their devices and keyrings, what they were granted and their groups
   * (`removeDevice` takes one device and leaves them the rest). `person`: their account, or a seat of theirs in another log
   * (`LogMember.seats`), by which they don't come in again. No sign-in, list or older invitation
   * brings them back, only a new grant to the account or a new invitation. An administrator does it who
   * holds everything they hold, or they do it themselves from a device the page approved. `proofs` and the answer as there.
   */
  async removePerson(person: string | SeatOfPerson, options: RemovalOptions = {}): Promise<Removed> {
    return (await devices()).removePerson(this.#devicesDesk, person, options)
  }

  /**
   * That this device was removed here, by whose key and when; null: it wasn't. Its person has to be told at once and plainly, for it may not have been them. `own`: a device of their own account
   * did it. `signs`: this one still stands among those who sign. Then its key and the recovery code are two, and bring everything back at once: a new device on the same
   * phone calls `removeDevice(byHex, { proofs: [<this device's key>, <the code>] })`.
   */
  wasRemoved(): OwnRemoval | null {
    const regs = this.session.authority?.latest().registers, by = regs?.revoked.get(this.id)
    if (regs === undefined || by === undefined) return null
    const account = regs.accounts.get(this.id), theirs = regs.accounts.get(by.byHex), name = regs.displayNames.get(displayNameKey(by.byHex, theirs))
    return { ...by, ...(name === undefined ? {} : { name }), own: account !== undefined && account === theirs, signs: this.id in regs.signers.devices }
  }

  /** How far the removal of a device that was removed goes by now (`Removed.stands`): it changes once somebody signs who does that for this log. */
  removalStands(principalHex: string): Promise<RemovalStands> { return this.session.removalStands([principalOf(principalHex)]) }

  /**
   * Give a person (`acct:<id>`, or a key without an account) a new seat, because they lost the secret behind what they did once and for
   * good (`seatSecrets`): to whoever counts seats they are somebody new. How often is for the page to say. Nobody does it for themselves.
   */
  async newSeat(person: string): Promise<void> { await this.#authority([{ relation: 'new_seat', person }]) }

  /**
   * Take a keyring back (`keyrings` lists them, with their person, device and time): its person does, from a
   * device the page approved, or an owner. It lets nobody in after this, and whom it let in without this
   * device knowing of them is out too: an approval signed before and shown only later does not count.
   */
  async revokeKeyring(principalHex: string): Promise<void> {
    await this.#remove(this.#takesBack(principalHex, true))
  }

  /** The entry that takes a keyring back. `keep`: with whom this device knows it let in; else they go, too. */
  #takesBack(principalHex: string, keep: boolean): AuthorityAssertion {
    const known = keep ? cameInThrough(this.session.authority?.latest().registers.returned ?? new Map(), principalOf(principalHex)) : []
    return { relation: 'revoke_keyring', principalHex: principalOf(principalHex), keeps: [...known].sort() }
  }

  async #remove(removal: AuthorityAssertion, added = NO_ONE): Promise<void> {
    if (this.session.authority === null) throw new Error('SESSION_NOT_SYNCED')
    const keys = this.#goneBy(removal)
    await this.#startEpochs(this.#keyedWithout(keys), { removed: keys, before: [removal], added })
    // A device of this person's own took their secret with it
    await this.#tendSeat()
  }

  /** Whom `removal` takes out by what this device knows. Who takes a keyring back stays, though it came in by it. */
  #goneBy(removal: AuthorityAssertion): ReadonlySet<PrincipalId> {
    const gone = new Set<PrincipalId>(this.#takesOut(removal))
    if (removal.relation === 'revoke_keyring') gone.delete(this.id)
    return gone
  }

  /**
   * The groups that need a new key in the same fact that takes `keys` out: each that this device may start one of (`#mayStart`). One that
   * it cannot key stays marked stale until an entitled admitter rotates it.
   */
  #keyedWithout(keys: ReadonlySet<PrincipalId>): string[] {
    const at = this.session.authority!.latest()
    return [...at.registers.groups].filter(([group]) => (!isCircle(group) || [...keys].some(key => inCircle(at.registers, group, key))) && capable(this.#authorityGenesis, at.registers, this.id, 'courier', `keys:${group}`, this.#keyTime(at)) && this.#mayStart(group)).map(([group]) => group)
  }

  /** Whom an assertion takes out, by what this device knows now: the devices and keyrings, or those who leave a circle. */
  #takesOut(a: AuthorityAssertion): readonly PrincipalId[] {
    const regs = this.session.authority!.latest().registers
    switch (a.relation) {
      case 'revoke_device': return [principalOf(a.principalHex)]
      // Also whoever came in through it since, unknown to the one who takes it back
      case 'revoke_keyring': return [principalOf(a.principalHex), ...[...cameInThrough(regs.returned, principalOf(a.principalHex))].filter(hex => !a.keeps.includes(hex))]
      case 'remove_person': return [...[...regs.accounts].flatMap(([hex, account]) => account === a.accountId ? [hex] : []), ...[...regs.keyringOwners].flatMap(([hex, owner]) => owner.accountId === a.accountId ? [hex] : [])]
      case 'approve_join': return regs.joinRequests.get(principalOf(a.principalHex))?.signIn?.lost ?? []
      case 'circle': return a.gone
      // Another person answers for the job, or takes it on with another key: the key it had ends
      case 'responsible': return regs.worksFor.get(accountSubject(a.job))?.person !== a.person || regs.acceptedKeys.has(`${a.job}\u0000${a.person}`) ? this.#keysOfJob(a.job) : []
      case 'accept': return regs.worksFor.get(accountSubject(a.job))?.person === regs.accounts.get(this.id) ? this.#keysOfJob(a.job) : []
      default: return []
    }
  }

  #keysOfJob(job: string): PrincipalId[] {
    const regs = this.session.authority!.latest().registers
    return [...regs.accounts].flatMap(([key, account]) => (account === job && !regs.revoked.has(key) ? [key] : []))
  }

  /**
   * The changes made here that came too late are said again, with today's date and new keys (`LogSession.lateChanges`). What somebody has
   * changed since stays as it is, and what the rules no longer let this device do isn't done: its person finds both in `ownChanges`.
   */
  #renewChanges(): Promise<void> {
    return this.#renewing ??= (async () => {
      for (const { id, says, groups, moot, shown } of this.session.lateChanges()) {
        const again = { insteadOf: id, ...(shown === undefined ? {} : { shown }) }
        if (says.length + groups.length === 0) { await this.session.refuseChange(id, moot); continue }
        const gone = new Set(says.flatMap(a => this.#takesOut(a)))
        // A group that this device can't key any more stays marked stale for one who can
        const keyed = new Set([...groups.filter(group => this.#mayStart(group)), ...(says.some(a => a.relation !== 'circle') && gone.size > 0 ? this.#keyedWithout(gone) : [])])
        try {
          if (gone.has(this.id)) await this.#authority(says, again)
          else await this.#startEpochs([...keyed], { removed: gone, before: says, added: new Set(says.flatMap(a => a.relation === 'circle' ? [...a.keepers, ...a.members] : [])), ...again })
        } catch (err) {
          if (!(err instanceof ChangeRefused)) throw err
          await this.session.refuseChange(id, { code: err.code, reason: err.reason })
        }
      }
    })().finally(() => { this.#renewing = null })
  }
  #renewing: Promise<void> | null = null

  /** The changes of the page's authority made on this device that aren't in force for everybody yet, or never will be: what a page shows as waiting (`OwnChange`). */
  ownChanges(): readonly OwnChange[] { return this.session.ownChanges() }

  /** The person has seen that a change of theirs has no effect: `ownChanges` no longer names it. */
  async dismissChange(id: string): Promise<void> { await this.session.dismissChange(id); this.#emitStatus() }

  /**
   * Enroll a keyring: a member whose keys this device derived (from a passkey's secret, say) and
   * holds only now. A keyring is a backup holder, not one of an account's devices: it is admitted
   * as its own key under the `scope` it is kept for (`recovery`, say; `keyrings({ scope })` lists
   * them, `removeDevice` removes one), signed in as no account (so it holds nothing an account or
   * `@signed-in` is granted), as `role` (reader by default: it only holds keys; any other role the
   * enroller must be able to grant), with its wrap key in the same fact, and sealed every epoch's
   * key; later rotations seal to it like to any member. A device that can derive the same keys later
   * takes them with `unlockWith`. `hostHeld: false` says that the service never has these keys: only such a keyring
   * can be one of the owner's proofs (`changeSigners`).
   *
   * Enrolling again is safe, and repairs an enrollment that stopped part way (a closed tab, a host
   * that lost its copy): the call returns only once the host holds the keyring's wrap key and a
   * lockbox of every epoch this device holds, each opening, with the keyring's own keys, to the
   * epoch key this device holds. It fills only what is missing: a write-once slot that holds
   * something else is refused, never replaced (`KEYRING_ACCOUNT_CONFLICT`, `KEYRING_SCOPE_CONFLICT`,
   * `KEYRING_WRAP_KEY_CONFLICT`, `KEYRING_LOCKBOX_CONFLICT`). A delivery the host did not take, or
   * keys it still lacks after one, throw `MEMBER_KEYS_NOT_STORED` (enroll again to retry). A new one with no
   * service in reach is enrolled all the same, and the answer says that none has it yet (`sent`).
   *
   * The keyring signs the entry that lets it in (`keyringOwner.agreed`). `insteadOf` names one that goes in the same entry, with
   * everybody it let in, also those this device knows of: the page gets new keys, and no moment has both or neither. `keep` leaves in
   * whom this device knows it let in, as `revokeKeyring` does. A keyring may name itself in `insteadOf`, to put another in its own
   * place: the page's keys that it holds go to the new one with the entry. A person does this alone where the new keyring is theirs
   * and no more than the old one, unless a rule at `/` about `renew` asks somebody.
   */
  async enrollKeyring(keyring: LogPrincipalIdentity, options: { readonly scope: string; readonly role?: string; readonly insteadOf?: string; readonly keep?: boolean; readonly hostHeld?: false }): Promise<KeyringEnrollment> {
    return (await devices()).enrollKeyring(this.#devicesDesk, keyring, options)
  }

  /**
   * Take the group keys sealed to a keyring this device derived (`LogSession.adoptGroupKeys`), then
   * read on: a member with no other member online opens the page with them. Returns the keys gained.
   */
  async unlockWith(keyring: LogPrincipalIdentity): Promise<number> {
    if (this.#needsBoot) {
      await this.#bootFromHost()
      this.#needsBoot = false
    }
    const gained = await this.session.adoptGroupKeys(keyring)
    if (gained > 0) {
      this.#keepBoxlessOnce = true
      await this.sync()
    }
    return gained
  }

  /**
   * Invite devices with a role (needs `admit`; `admin` for strong roles); returns the token to share.
   * Who joins reads the whole history (`admitMember`). With `accountId` (the invitee's email
   * account, say), the invite admits only a device signed in as that account: a forwarded link is no
   * use to anyone else. The log keeps a digest of the account, never the account itself.
   */
  async createInvite(params: { readonly role: string; readonly maxUses?: number; readonly expiresAtMs?: number; readonly accountId?: string; readonly signal?: AbortSignal }): Promise<LogInvitation> {
    return (await devices()).createInvite(this.#devicesDesk, params)
  }

  async revokeInvite(inviteId: string): Promise<void> {
    await this.#authority([{ relation: 'revoke_invite', inviteId }])
  }

  /** The log's invitations (ids, roles, uses), as this device folded its authority. */
  invites(): readonly (InviteRegister & { readonly inviteId: string })[] {
    const at = this.session.authority?.latest()
    return at === undefined ? [] : [...at.registers.invites].map(([inviteId, inv]) => ({ inviteId, ...inv }))
  }

  /**
   * Publish a release on `branch` (default `main`; needs `bind`): its files' `chronolog-tree/v1`
   * root, HTML entry, and each file's sha256, size and media type. The log's host serves it.
   */
  async publishRelease(params: { readonly branch?: string; readonly treeRoot: string; readonly entry: string; readonly files: Readonly<Record<string, ReleaseFile>>; readonly approved?: Approver }): Promise<void> {
    const branch = params.branch ?? 'main'
    // Whoever approves it is shown what changes, and that has to hold when it counts
    const replaces = params.approved === undefined ? {} : { replaces: releaseDigest(this.session.authority?.latest().registers.releases.get(branch)) }
    await this.#authority([{ relation: 'release', branch, treeRoot: params.treeRoot, entry: params.entry, files: params.files, ...replaces }], withApproval(params))
  }

  /** Withdraw `branch`'s release (needs `bind`). */
  async unpublishRelease(branch: string, options: { readonly approved?: Approver } = {}): Promise<void> {
    await this.#authority([{ relation: 'unrelease', branch }], withApproval(options))
  }

  /** Route participants matching `key` (`acct:…`, `pid:…`, `invite:…`, `link:…`, `default`) to `branch`; null removes it (needs `admin`). */
  async setRoute(key: string, branch: string | null, options: { readonly approved?: Approver } = {}): Promise<void> {
    await this.#authority([{ relation: 'route', key, branch }], withApproval(options))
  }

  /** Set who may read a published branch as the page host serves it (needs `admin`); null: everyone. */
  async setBranchPolicy(branch: string, policy: BranchPolicy | null): Promise<void> {
    await this.#authority([{ relation: 'branch_policy', branch, policy }])
  }

  /** Each branch's read policy (a branch without one is everyone's). */
  branchPolicies(): Readonly<Record<string, BranchPolicy>> {
    const at = this.session.authority?.latest()
    return at === undefined ? {} : Object.fromEntries([...(at.registers.branchPolicies ?? new Map())])
  }

  /** Each branch's release, as this device folded the log's authority. */
  releases(): Readonly<Record<string, ReleaseRegister>> {
    const at = this.session.authority?.latest()
    return at === undefined ? {} : Object.fromEntries([...at.registers.releases])
  }

  /**
   * What the approval window wants to look at (`openApproval`'s `object`), as far as the log has it: the release and the program that are
   * replaced, a program's source, somebody's request. A published file and a Git object are the page's to find. Null: not here.
   */
  async approvalObject(what: ApprovalObject): Promise<Uint8Array | null> {
    if ('number' in what) return (await deviceNumbersFile()).numberObject(this, this.#comparing, what)
    return (await import(/*! @chronolog-lazy */ './session-approvals.js')).approvalObjectOf(this.session, what)
  }

  /** The log's participant routes (key to branch). */
  routes(): Readonly<Record<string, string>> {
    const at = this.session.authority?.latest()
    return at === undefined ? {} : Object.fromEntries([...at.registers.routes])
  }

  /**
   * Join the log as this device: with the host's sign-in attestation, an invitation's token, or an
   * open role. The log decides; on success the device syncs as a member (its wrap key published, so
   * an online admitter seals it the group keys).
   */
  async join(how: LogJoin): Promise<void> {
    let entered: string
    this.#joining++
    try {
      const { id, standing, lockboxes, boot } = await this.#atSomeHost(async () => {
        const bootReq = this.#needsBoot
          ? await this.session.prepareBootRequest({
              authenticated: true,
              ...(this.#checkpointTrust === 'none'
                ? { checkpoints: false }
                : { pictures: this.#openOptions.onPictures !== undefined }),
            })
          : undefined
        return (await this.session.entrance()).join(how, this.session.seatSecrets, bootReq)
      })
      if (boot !== undefined) this.#pendingJoinBoot = boot
      // The sync brings the rights; keys the service sealed in its answer wait for them
      await this.session.ingestPeerLockboxes(lockboxes)
      this.session.takeStanding(standing)
      entered = id
    } finally { this.#joining-- }
    await this.#hear(undefined, () => this.session.authority?.has(entered) === true)
  }

  /** After a step on the way in: read on where the log is open to this device now, or show that it waits. `has`: whether what was read has the step. */
  async #hear(standing?: LogStanding, has: () => boolean = () => this.can('read')): Promise<void> {
    if (standing !== undefined) this.session.takeStanding(standing)
    if (this.session.outside === null) await this.#readOn(has)
    else { this.#syncError = null; this.#emitStatus() }
  }

  /** Who waits until the cycle under way has read the log, while it is still at that (`#readOn`). */
  #reading: { readonly done: Promise<void>; readonly end: () => void } | null = null

  /**
   * Read the log as it is for this device now. What the cycle tends to after that (keys for others, a place among the signers) holds up
   * nobody: whoever just came in can read and write before it. How it went is in the status, as for `sync`. A cycle that
   * was under way already serves as well if it read what this device waits for (`has`): the page's first one often does.
   */
  async #readOn(has: () => boolean): Promise<void> {
    await this.#askAnew()
    const before = this.#syncing
    if (before !== null) await this.#reading?.done
    if (before === null || !has()) {
      if (before !== null) { this.#syncAgain = true; await before }
      void (this.#syncing ?? this.#cycle())
      await this.#reading?.done
    }
    await this.session.foldsHeld()
  }

  /** Somebody asks for the log now, whatever the last answers were. */
  async #askAnew(): Promise<void> {
    this.session.mayLack()
    this.#sharedKeys = null
    await this.session.flushDeferredFolds()
    this.#hostGone = false
    this.#waitStreak = 0
  }

  /** Joins in flight (`join`): a sync meanwhile leaves the keys to the join's answer. */
  #joining = 0

  /** Publish this device's wrap key once it is a member, so others can seal group keys to it. */
  async #ensureWrapKey(): Promise<void> {
    if (this.#wrapKeyDue()) await this.#authority([{ relation: 'wrap_key', wrapKeyHex: bytesToHex(this.identity.wrapPublicKey) }])
  }

  #wrapKeyDue(): boolean {
    const at = this.session.authority?.latest()
    return at !== undefined && this.can('read') && at.registers.wrapKeys.get(this.id) !== bytesToHex(this.identity.wrapPublicKey)
  }

  /**
   * The keys that a change of the rights gives somebody. The change stands whatever becomes of them: while the service doesn't answer, the
   * links bring them, and the next sync does what is left.
   */
  async #handOnKeys(): Promise<void> {
    try { await this.#deliverKeys() } catch (err) {
      if (this.#closed) return
      this.#failed(err)
      this.#silent()
      await this.#deliverKeysNow(null, false, false).catch(() => undefined)
    }
  }

  /** The person's own secrets for the log. Rights by name work without them: a round that fails here is made up for by the next. */
  #tendSeat(ask = true): Promise<void> {
    // Nobody tells this device of new boxes: it looks with each sync, as for a group's key
    if (ask && !this.#pushed) this.session.seatSecrets.boxesCame()
    return this.session.seatSecrets.tend(boxes => this.#mesh?.pushLockboxes(boxes) ?? new Set()).catch(() => undefined)
  }

  /** Whether this device hands keys to everybody who may have them. */
  get #isCourier(): boolean { return this.can('admit') || this.can('courier') }

  /** To whom this device hands the key of a group: a courier to everybody who may have it, others to what works for their person. */
  #delivers(at: AuthorityAt, group: string, to: LogMember): boolean {
    return isCircle(group) || this.#isCourier || worksForPersonOf(at.registers, to.principalHex, this.id)
  }

  /** The groups whose keys this device hands on (`#delivers`), and those of its circles. A circle that is due a new key waits for it. */
  #groupsToDeliver(at: AuthorityAt): (readonly [string, GroupEpochRegister])[] {
    const person = at.registers.accounts.get(this.id)
    const some = this.#isCourier || (person !== undefined && at.registers.worksFor.size > 0 && memberIndex(at.registers).workers.has(accountSubject(person)))
    return [...at.registers.groups].filter(([group]) => (isCircle(group) ? this.holdsGroup(group) && !at.registers.staleGroups.has(group) : some))
  }

  #handsOnKeys(): boolean {
    const at = this.session.authority?.latest()
    return at !== undefined && this.#groupsToDeliver(at).length > 0
  }

  /** The epochs handed on unasked: whoever comes into a circle reads from then on (`shareCircleHistory` gives the rest). */
  #toDeliver(group: string, g: GroupEpochRegister): readonly string[] {
    return isCircle(group) ? [g.currentEpoch] : [...g.epochs.keys()]
  }

  // --- Keys this device owes ---
  //
  // Which member a device owes which key follows from the log (who may read a group, under which
  // wrap key, which key it commits for each epoch), the keys it holds, and what is delivered
  // (`#keysOwed`). A change of either, by whatever way, makes it look again (`#lookAtKeys`): over its
  // links at once, and by a sync where the service has to take part. Nobody has to know who let a
  // member in, or how this device heard of it. Looking asks nobody anything: what is owed is decided
  // from what this device holds. Of several members online that owe the same, one delivers
  // (`#keyTurn`); the others hear from the service's notice that it is done.

  /** Keys (`owedKeyId`) the service holds a lockbox of. */
  readonly #delivered = new Set<string>()
  /** Keys handed over a link only: they still have to be stored on the service. */
  readonly #handed = new Set<string>()
  /** The lockboxes the service said it stored (`lockboxTag`), until this device owes what is in them. */
  readonly #stored = new Set<string>()
  /** When this device's turn is to do what several may owe, by its name (`#keyTurn`). */
  readonly #keyTurns = new Map<string, number>()
  /** The missing keys this device last asked the service for. */
  #keysAsked = ''
  /** Keys nothing can be sealed to: their member published a wrap key that is none. */
  readonly #unsealable = new Set<string>()
  /** What this device found it owes and could not deliver yet (`LogApplicationStatus.owedKeys`). */
  #owedKeys: readonly OwedKey[] = []
  /** The delivery in progress: deliveries through the service run one at a time, each after the one before it. */
  #delivering: Promise<unknown> = Promise.resolve()
  /** A sync runs and has yet to deliver: what it pulls until then needs no look of its own. */
  #deliveryAhead = false

  /**
   * Every key this device holds and hands on (`#groupsToDeliver`) that a member entitled to it may
   * lack, of every epoch and not only the current one. A member reads the log in order, so a key it
   * lacks for an earlier epoch would stop it before every later fact, those it could read included.
   */
  #keysOwed(explicitRecipient: string | null = null): OwedKey[] {
    const at = this.session.authority?.latest()
    if (at === undefined) return []
    const owed: OwedKey[] = []
    for (const [group, g] of this.#groupsToDeliver(at)) {
      // A group's keys go only to the members its policy admits
      const members = this.#recipients(group, NO_ONE, explicitRecipient).filter(m => this.#delivers(at, group, m))
      for (const epoch of this.#toDeliver(group, g)) {
        const key = this.session.getGroupKey(group, epoch)
        if (key === null) continue
        // Writes go under the newest epoch: a writer joining a hidden-sender group mid-epoch needs a
        // pseudonym on that epoch's list to write at all
        const hidden = epoch === g.currentEpoch && (g.pseudonyms.get(epoch)?.size ?? 0) > 0
        for (const member of members) {
          const wrapKeyHex = at.registers.wrapKeys.get(member.principalHex)!
          const id = owedKeyId(group, epoch, member.principalHex, wrapKeyHex)
          if (this.#delivered.has(id) || this.#unsealable.has(id)) continue
          // Somebody else delivered it since
          if (this.#stored.size > 0 && this.#stored.delete(lockboxTag(this.logId, { group, epoch, recipientHex: member.principalHex }))) {
            this.#delivered.add(id)
            continue
          }
          owed.push({ group, epoch, key: key.key, member, wrapKeyHex, id, pseudonym: hidden && this.session.authority!.writes(member.principalHex) })
        }
      }
    }
    return owed
  }

  /** Seal an epoch's key to a member; null where the member published a wrap key that is none (nobody else waits for that). */
  async #seal(group: string, epochKey: Uint8Array, principalHex: string, wrapKeyHex: string, pseudonymSeed?: Uint8Array): Promise<GroupLockbox | null> {
    try {
      return await sealGroupLockbox({
        logId: this.logId, group, epochKey, recipientHex: principalHex, recipientWrapPublicKey: hexToBytes(wrapKeyHex),
        ...(pseudonymSeed !== undefined ? { pseudonymSeed } : {}),
      })
    } catch {
      this.#unsealable.add(owedKeyId(group, epochKeyCommitment(epochKey), principalHex, wrapKeyHex))
      return null
    }
  }

  /** Starting a group's next epoch, among the turns. */
  #epochWork(group: string): KeyWork {
    return { name: `epoch:${group}@${this.session.authority?.latest().registers.groups.get(group)?.currentEpoch ?? ''}`, group }
  }

  /** All that this device has to do about keys and that others may owe as well. */
  #keyWork(): KeyWork[] {
    return [...this.#keysOwed().map(keyWorkOf), ...this.#groupsToRotate().map(group => this.#epochWork(group))]
  }

  /**
   * When it is this device's turn to do `work` that others online may owe as well: at once for the
   * first of them, later for each next. Whoever made the change (`own`) is always first. The order is that
   * of the devices' ids, the same for everybody: for a circle's keys its members, else those who hand keys to all
   * (`#isCourier`), and anybody else after them. Presence says who is online. Without presence nobody can know, and chance keeps them apart.
   */
  #keyTurn({ name, group }: KeyWork, own = false): number {
    let at = this.#keyTurns.get(name)
    if (at === undefined || own) {
      const online = this.#signalEngine?.presence.online().map(e => e.device) ?? []
      const circle = isCircle(group) ? new Set(this.#recipients(group).map(m => m.principalHex)) : null, late = circle === null && !this.#isCourier
      const before = own ? 0 : online.length > 0
        ? this.members().filter(m => m.principalHex !== this.id && (late || m.principalHex < this.id) && m.keyringScope === undefined && online.includes(m.principalHex) &&
          (circle?.has(m.principalHex) ?? (m.capabilities.includes('admit') || m.capabilities.includes('courier')))).length
        : this.#pushed ? Math.random() : 0
      this.#keyTurns.set(name, at = Date.now() + Math.min(before, KEY_TURNS_MAX) * KEY_TURN_MS)
    }
    return at
  }

  /**
   * The log's authority or the keys this device holds changed: hand linked members what it owes them
   * now, with no request, and sync if it still has to do something about keys a moment later (store what
   * the service lacks, rotate a group a member left, publish its own wrap key, fetch one it lacks).
   * Whoever made the change does that as a rule: the moment lets them. What a link brought (`linked`) waits for no sync under way:
   * the service may never answer it.
   */
  #lookAtKeys(linked = false, own = false): void {
    if (this.#closed || (this.#deliveryAhead && !linked) || this.#awaitsBoot) return
    const works = this.#keyWork(), names = new Set(works.map(w => w.name))
    for (const name of this.#keyTurns.keys()) if (!names.has(name)) this.#keyTurns.delete(name)
    for (const work of works) this.#keyTurn(work, own)
    void this.#deliverKeysNow(null, false).catch(() => {})
    this.#lookAgain(CHANGE_LINK_GRACE_MS)
  }

  /** The first answer of the service is still to come and will bring what the log says; a service that gives none is waited for no longer. */
  get #awaitsBoot(): boolean { return this.#needsBoot && this.#silentSinceMs === null }

  /** After `delayMs` (or sooner, if a look is due sooner): do what this device has to do about keys by then. */
  #lookAgain(delayMs: number): void {
    this.#due.in('keys', delayMs, () => {
      void this.#keysDue().then(due => {
        if (due === null) return
        if (due > Date.now()) this.#lookAgain(due - Date.now())
        else if (this.#pushed || this.#intervalMs > 0) this.#moved()
      }).catch(() => {})
    })
  }

  /** Look again when the next turn of this device comes for what it left to others when it looked, at `lookedMs`. That can be over by now. */
  #lookLater(lookedMs: number): void {
    const later = this.#keyWork().map(work => this.#keyTurn(work)).filter(at => at > lookedMs)
    if (later.length > 0) this.#lookAgain(Math.max(0, Math.min(...later) - Date.now()))
  }

  /** When this device next has to do something about keys that no work under way does (null: never; what is past: now). */
  async #keysDue(): Promise<number | null> {
    await Promise.all([this.#delivering, this.#rotating].map(work => within(KEY_WORK_PATIENCE_MS, work).catch(() => undefined)))
    if (this.#closed || this.#deliveryAhead || this.#awaitsBoot) return null
    const now = Date.now(), owed = this.#keysOwed(), mine = owed.filter(t => this.#keyTurn(keyWorkOf(t)) <= now)
    if (mine.length > 0 || this.#owedKeys.length > 0) {
      this.#owedKeys = mine
      this.#emitStatus()
    }
    const missing = this.#missingKeys().map(k => `${k.group}@${k.epoch}`).join()
    if (this.#wrapKeyDue() || (missing !== '' && missing !== this.#keysAsked)) return now
    const turns = this.#keyWork().map(work => this.#keyTurn(work))
    return turns.length === 0 ? null : Math.min(...turns)
  }

  /**
   * Deliver every key this device owes (`#keysOwed`) and the service lacks. One delivery runs at a
   * time (a sync and an admission both deliver): the next one starts from what the last one
   * delivered, so this device seals each lockbox once. `inTurnOnly`: only what it is this device's
   * turn to deliver (`#keyTurn`).
   */
  #deliverKeys(recheck: string | null = null, inTurnOnly = false): Promise<void> {
    const run = inTurn(this.#delivering, () => {
      // Ask the host again about `recheck`'s lockboxes, whatever this device delivered before
      if (recheck !== null) for (const id of this.#delivered) if (id.includes(`:${recheck}:`)) this.#delivered.delete(id)
      return this.#deliverKeysNow(recheck, true, inTurnOnly)
    })
    this.#delivering = run
    return run
  }

  /**
   * Seal what is owed and hand it over: to linked members over their links (`LogPeerMesh.pushLockboxes`),
   * and, with `service`, all of it that the service lacks to the service, for members no link reaches.
   * Without it no request is made: a member a link admitted reads at once, and the service's copy
   * follows a moment later (`#lookAgain`). A writer of a hidden-sender epoch needs a pseudonym listed on the log,
   * an authority write, so its key goes through the service only.
   */
  async #deliverKeysNow(explicitRecipient: string | null, service: boolean, inTurnOnly = !service): Promise<void> {
    await this.#tendSeat(service)
    if (!this.#handsOnKeys()) { this.#owedKeys = []; return }
    const linked = new Set(this.#mesh?.list().map(info => info.peer))
    if (!service && linked.size === 0) return
    const now = Date.now()
    const owed = this.#keysOwed(explicitRecipient).filter(t => (service || (linked.has(t.member.principalHex) && !t.pseudonym && !this.#handed.has(t.id))) &&
      (!inTurnOnly || this.#keyTurn(keyWorkOf(t)) <= now))
    let lacking = owed
    try {
      if (service) {
        // Which of them the host already holds a lockbox for: one request per MAX_LOCKBOX_PRESENCE, not one each
        const held = await this.session.lockboxPresence(owed.map(t => ({ group: t.group, epoch: t.epoch, recipientHex: t.member.principalHex })))
        lacking = owed.filter(t => !held.has(`${t.group}@${t.epoch}:${t.member.principalHex}`))
      }
      const lockboxes: GroupLockbox[] = [], sealed: OwedKey[] = []
      const pseudonyms = new Map<string, { group: string; epoch: string; hashes: string[] }>()
      for (const t of lacking) {
        const pseudonym = t.pseudonym ? createPseudonym() : null
        const lockbox = await this.#seal(t.group, t.key, t.member.principalHex, t.wrapKeyHex, pseudonym?.seed)
        if (lockbox === null) continue
        lockboxes.push(lockbox)
        sealed.push(t)
        if (pseudonym === null) continue
        const list = pseudonyms.get(`${t.group}@${t.epoch}`) ?? { group: t.group, epoch: t.epoch, hashes: [] }
        list.hashes.push(pseudonym.hash)
        pseudonyms.set(`${t.group}@${t.epoch}`, list)
      }
      if (!service) {
        const reached = this.#mesh?.pushLockboxes(lockboxes)
        const handed = sealed.filter(t => reached?.has(t.member.principalHex) === true)
        for (const t of handed) this.#handed.add(t.id)
        return
      }
      if (pseudonyms.size > 0) {
        // The new pseudonyms are listed in the same authority fact that stores their lockboxes
        await this.#authority(
          [...pseudonyms.values()].map(p => ({ relation: 'group_pseudonyms' as const, group: p.group, epoch: p.epoch, pseudonyms: [...p.hashes].sort() })),
          { lockboxes },
        )
      } else if (lockboxes.length > 0) {
        await this.session.storeLockboxes(lockboxes)
        this.#mesh?.pushLockboxes(lockboxes)
      }
      if (lockboxes.length > 0) this.#expectReader()
      for (const t of owed) this.#delivered.add(t.id)
      this.#owedKeys = []
    } catch (err) {
      if (service) this.#owedKeys = lacking.filter(t => !this.#handed.has(t.id) && !this.#unsealable.has(t.id))
      throw err
    }
  }

  // --- sync and status ---

  get status(): LogApplicationStatus {
    const missingKeys = this.#missingKeys()
    const outboxPlan = this.#closed ? null : hasPendingOutbox(this)
    return {
      phase: this.#closed ? 'closed' : 'ready',
      database: 'ready',
      online: this.session.online,
      network: this.#paused ? 'paused' : this.session.online ? 'online' : 'offline',
      links: this.#mesh?.list().length ?? 0,
      signalStream: this.#pushed && !this.#paused,
      pendingOperations: this.session.pendingCount + this.session.rewritesDue,
      outbox: { pending: outboxPlan?.pendingCount ?? 0, ackDue: outboxPlan?.ackCount ?? 0, lastError: this.#lastOutboxError },
      lastSyncAtMs: this.#lastSyncAtMs,
      syncError: this.#syncError,
      standing: this.session.outside,
      confirm: this.#confirmNeeds(),
      ...(this.#contentPublishError !== null && { contentPublishError: this.#contentPublishError }),
      ...(this.#lastPrefetchError !== null && { lastPrefetchError: this.#lastPrefetchError }),
      canAuthor: this.session.outside === null && (this.session.authority === null || this.session.authority.writes(this.id) || (!this.session.authority.latest().registers.banned.has(this.id) && opensWrites(this.session.authority.latest().registers, ANYONE))),
      awaitingKeys: missingKeys.length > 0,
      missingKeys,
      arriving: this.session.peerDomains().map(spec => spec.domain).filter(domain => this.session.heldForCheckpoint(domain) && this.#readable(domain)).sort(),
      owedKeys: this.#owedKeys.map(({ group, epoch, member }) => ({ group, epoch, principalHex: member.principalHex })),
      interruptedFolds: [...this.session.interruptedFolds].map(([domain, i]) => ({ domain, ...i })),
      unsavedFolds: [...this.session.unsavedFolds].map(([domain, reason]) => ({ domain, reason })),
      wrongRoots: [...this.session.wrongRoots],
      hostLacks: this.session.hostLacks,

      hostMissing: this.#syncError?.startsWith('LOG_NOT_FOUND') === true,
      hostRestored: this.session.hostRestored !== null,
      onlyHere: this.session.onlyHere,
      ownChanges: this.session.ownChanges().length,
      hostGone: this.#hostGone,
      canRestoreHost: this.session.canRestoreHost,
    }
  }

  /** The keys this device sealed for others went with the service's store: it seals them again. */
  #serviceLostKeys(): void {
    this.#delivered.clear()
    this.#stored.clear()
    this.session.seatSecrets.sealAgain()
    this.#needsBoot = true
  }

  /** The service doesn't let this device read the log. Where that is news, and the log was given back, it syncs once more, to add what it holds. */
  #heardOutside(known: boolean): void {
    this.#syncError = null
    if (!known && this.session.owesRestored) this.#kick(0)
  }

  /** Add what this device holds beyond a log that another copy gave back, once for each time the service lost it; whoever can't add all of it looks again after others wrote. */
  async #addToRestored(): Promise<void> {
    if (!this.session.owesRestored && !this.session.onlyHereMoved) return
    const first = this.session.owesRestored
    await this.session.addToRestored()
    if (!first || this.session.owesRestored) return
    this.#serviceLostKeys()
    this.#kick(0)
  }

  onStatus(listener: (status: LogApplicationStatus) => void): () => void {
    this.#statusListeners.add(listener)
    return () => this.#statusListeners.delete(listener)
  }

  #emitStatus(): void {
    const status = this.status
    for (const l of this.#statusListeners) l(status)
    for (const w of [...this.#foldWaiters.keys()]) w()
    // Who may signal and who is a reader follow the authority this sync may have advanced
    const authority = (this.session.authority?.size ?? 0) + this.session.signedInGuestsVersion
    if (authority !== this.#authoritySeen) {
      this.#authoritySeen = authority
      this.#signalEngine?.authorityChanged()
      if (this.#mesh !== null) this.#mesh.refresh()
      else if (this.#peersOptions !== null) this.#meshed().catch(() => undefined)
    }
  }

  #authoritySeen = -1

  /** Sync with the service (true) or not (false); while the network is paused, takes effect on `resume`. */
  setOnline(online: boolean): void {
    this.#wantOnline = online
    this.session.setOnline(online && !this.#paused)
    this.#emitStatus()
    if (online && !this.#paused) this.#asked()
  }

  #wantOnline = true
  #paused = false
  #networkApi: LogNetworkApi | null = null

  get network(): LogNetworkApi {
    if (this.#networkApi !== null) return this.#networkApi
    const app = this
    return this.#networkApi = {
      pause: () => app.#pauseNetwork(),
      resume: () => { app.#resumeNetwork() },
      get paused() { return app.#paused },
    }
  }

  async #pauseNetwork(): Promise<void> {
    if (this.#paused || this.#closed) return
    this.#paused = true
    this.session.setOnline(false)
    this.#due.drop('sync')
    this.#signalEngine?.setPaused(true)
    // Ends the open signal stream (or its retry wait); the loop does not start again while paused
    this.#signalWatchStop?.abort()
    this.#emitStatus()
    await this.#mesh?.pause()
    this.#emitStatus()
  }

  #resumeNetwork(): void {
    if (!this.#paused || this.#closed) return
    this.#paused = false
    this.session.setOnline(this.#wantOnline)
    this.#signalEngine?.setPaused(false)
    this.#mesh?.resume()
    if (this.#wantOnline) this.#asked()
    if (this.#relayWanted()) this.#startSignalLoop()
    this.#emitStatus()
  }

  /** The root log of this log's fork family (itself unless it is a copy). */
  get familyRootLogId(): string {
    return familyRootOf(this.genesis)
  }

  /**
   * Family-targeted command facts this device holds final, across the public domains, exactly as
   * signed: what a copy following this log, or a parent merging from it, imports. `after` is the
   * per-domain place a previous call returned (`next`).
   */
  familyFacts(after: Readonly<Record<string, { readonly authorTimeMs: number; readonly factId: string }>> = {}, limit = 256): {
    readonly facts: readonly { readonly domain: string; readonly factId: string; readonly entry: GivenEntry }[]
    readonly next: Readonly<Record<string, { readonly authorTimeMs: number; readonly factId: string }>>
  } {
    const facts: { domain: string; factId: string; entry: GivenEntry }[] = []
    const next: Record<string, { authorTimeMs: number; factId: string }> = { ...after }
    for (const { domain, privacy } of this.session.domains) {
      if (privacy.content !== 'public') continue
      const page = this.session.familyFacts(domain, { ...(after[domain] !== undefined ? { after: after[domain] } : {}), limit })
      for (const f of page) {
        facts.push({ domain, factId: f.factId, entry: { entry: f.entry, keys: f.keys } })
        next[domain] = { authorTimeMs: f.authorTimeMs, factId: f.factId }
      }
    }
    return { facts, next }
  }

  /**
   * `familyFacts` that also reaches before a domain's checkpoint, fetching those facts from the
   * service, or from this device's store where it has them (`LogSession.fetchFamilyFacts`): what
   * following and merging use, since a session holds only the facts after the state it started from.
   */
  async fetchFamilyFacts(after: Readonly<Record<string, { readonly authorTimeMs: number; readonly factId: string }>> = {}, limit = 256): Promise<{
    readonly facts: readonly { readonly domain: string; readonly factId: string; readonly entry: GivenEntry }[]
    readonly next: Readonly<Record<string, { readonly authorTimeMs: number; readonly factId: string }>>
  }> {
    const facts: { domain: string; factId: string; entry: GivenEntry }[] = []
    const next: Record<string, { authorTimeMs: number; factId: string }> = { ...after }
    for (const { domain, privacy } of this.session.domains) {
      if (privacy.content !== 'public') continue
      const page = await this.session.fetchFamilyFacts(domain, { ...(after[domain] !== undefined ? { after: after[domain] } : {}), limit })
      for (const f of page) {
        facts.push({ domain, factId: f.factId, entry: { entry: f.entry, keys: f.keys } })
        next[domain] = { authorTimeMs: f.authorTimeMs, factId: f.factId }
      }
    }
    return { facts, next }
  }

  /**
   * Admit another family log's commands (`familyFacts`' `entry`) with their original signatures (following a parent,
   * merging from a copy): each enters as an import this device signs now, folded at the import's
   * place under this log's own rules, so an author it does not let write is refused, and a command
   * final in its own log is never refused here as late. They are grouped by the domain of their
   * topic here. `admitAuthors` (an admin's choice, a copy keeping its parent's writers) first admits,
   * as that role, each author that does not write here as a member (`LogSession.importFamilyFacts`).
   * A result is `ok` only when this log keeps the fact.
   */
  async importFamilyFacts(given: readonly GivenEntry[], options?: { readonly admitAuthors?: string }): Promise<readonly { readonly factId: string; readonly ok: boolean; readonly known?: boolean; readonly importId?: string; readonly code?: string; readonly reason?: string }[]> {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    const entries = [...given]
    return (await import('./log-session-family.js')).importByDomain(this, entries, options)
  }

  /**
   * Sync with the log service now: push the outbox, pull the authority and every domain this device
   * holds. What the device holds by then is folded, what a link brought meanwhile included, and
   * queries show it. A fold that lacks something stops there and is not waited for further:
   * `status` says what is missing. A domain held for its checkpoint is not waited for: its
   * checkpoint is read and installed in the background, and its data arrives from it (`caughtUp`
   * waits for that too, and `status.arriving` names it until then).
   */
  async sync(): Promise<void> {
    await this.#askAnew()
    this.#allKeysAsked = true
    // The first cycle of an opening page serves as well while it still reads and nothing was written here since. Once it has read
    // (a join ends there already), what this device did since is not in what it hands on.
    if (this.#syncing !== null && this.#bootCycleRunning && this.#reading !== null && this.session.pendingCount === 0) {
      while (this.#syncing !== null) await this.#syncing
    } else {
      // One cycle that began after this, and what it leaves to the next. Not those that only new writes and other callers ask for:
      // where somebody writes all the time there is always one more
      const enough = this.#cycles + 1
      await this.#cycle()
      while (this.#syncing !== null && (this.#cycles <= enough || this.#goesOn)) await this.#syncing
    }
    await this.session.foldsHeld()
    await this.#deviceActsComing
  }

  /**
   * Sync, then wait for the checkpoints read in the background and the pulls after them: every
   * domain this device reads then holds what the log held, and shows it (`sync`). A domain it
   * cannot read yet stays held.
   */
  async caughtUp(): Promise<void> {
    await this.sync()
    while (this.#checkpointRun !== null) {
      await this.#checkpointRun
      // The install's finally block already requests the next cycle, even on failure.
      // Drain that cycle and any queued work without scheduling another full pull.
      while (this.#syncing !== null) await this.#syncing
    }
    await this.session.foldsHeld()
  }

  #needsBoot = true
  #bootCycleRunning = false
  /** Somebody asked for the sync (`sync`): it delivers every key this device owes, whoever else could. */
  #allKeysAsked = false

  /** Run a sync cycle now, or once more after the one running. */
  #cycle(): Promise<void> {
    if (this.#closed) return Promise.resolve()
    if (this.#syncing !== null) {
      this.#syncAgain = true
      return this.#syncing
    }
    this.#due.drop('sync')
    this.#cycles++
    this.#goesOn = this.#unfinished
    this.#unfinished = false
    const boot = this.#needsBoot || this.#checkpointDue()
    this.#bootCycleRunning = boot && this.#needsBoot
    let end!: () => void
    const reading = this.#reading = { done: new Promise<void>(resolve => { end = resolve }), end }
    this.#syncing = this.#runSync(boot).finally(async () => {
      end()
      if (this.#reading === reading) this.#reading = null
      // What is written from here on goes out with the next cycle
      this.#cycleEnds = true
      await this.#foregroundPush
      this.#cycleEnds = false
      this.#bootCycleRunning = false
      this.#syncing = null
      if (this.#closed) return
      if (this.#hostGone) { this.#syncAgain = this.#unfinished = false; return }
      this.#scheduleVoteDue()
      this.#scheduleCheckpointDue()
      if (this.#pushed) void this.session.takeOffers().catch(() => undefined)
      if (this.#syncAgain) {
        this.#syncAgain = false
        void this.#cycle()
      } else if (this.#settleWaiters.size > 0 && this.#syncError === null && this.session.online && this.#quietMs() !== null) {
        // Finality comes with voters' closings, a moment after the last entry: a notice that is lost
        // must not hold up who waits. Share one timer
        // across callers and stop when the last one settles.
        const delay = Math.min(5_000, this.#quietMs()! + 50)
        this.session.mayLack(this.#settleWaiters.values())
        this.#kick(this.#intervalMs > 0 && !this.#pushed ? Math.min(delay, this.#intervalMs) : delay)
      } else if (this.#intervalMs > 0 && !this.#pushed) {
        this.#kick(this.#fallbackDelay())
      } else if (this.#intervalMs > 0 && this.#waiting()) {
        // While the service pushes notices of new facts, a notice (or the stream's reconnect) syncs.
        // A session still waiting (unsent writes, a key it lacks, a failed sync) keeps a timer, since
        // what unblocks it need not come with a notice; it backs off while nothing changes.
        this.#kick(this.#waitDelay())
      } else if (this.#intervalMs === 0 && this.#settleWaiters.size > 0 && this.session.online) {
        // Without a timer, someone awaiting a final outcome would otherwise wait for an unrelated
        // write or sync after a failed pass: keep syncing, backing off, until it lands.
        this.#kick(backoffMs(Math.min(this.#waitStreak++, 7), { baseMs: 50, maxMs: 5_000, jitter: 0 }))
      } else {
        this.#waitStreak = 0
      }
    })
    return this.#syncing
  }

  /** Consecutive wakes that found the vote already overdue (backs the timer off). */
  #voteOverdue = 0

  /** Whether this device votes from the next period on, where members vote while they are there (`LogSession.validates`). An app decides it by its battery and connection, say. */
  validate(on: boolean): void {
    this.session.validates = on
    this.#scheduleVoteDue()
  }

  /**
   * A signer's votes fall due with time alone (a closing one once a window passes),
   * and no write or notice need come then: one debounced timer syncs when the next is due
   * (`LogSession.nextVoteDueAt`). One already overdue retries backing off, so a vote that
   * cannot be signed never spins syncs.
   */
  #scheduleVoteDue(): void {
    const due = this.session.signsFinality ? this.session.nextVoteDueAt() : null
    if (due === null) {
      this.#due.drop('votes')
      this.#voteOverdue = 0
      return
    }
    const alone = this.#silentSinceMs !== null || !this.session.online, wait = Math.max(due - this.session.nowMs(), alone ? this.#aloneIn() : 0)
    const delay = wait > 0
      ? (this.#voteOverdue = 0, wait + 50)
      : backoffMs(Math.min(this.#voteOverdue++, 6), { baseMs: 1_000, maxMs: 60_000, jitter: 0 })
    this.#due.in('votes', delay, () => { void this.#giveVotes() })
  }

  /** Give the votes that are due now. A device that the service tells of every change has nothing to ask it before: the votes go out by themselves. Any other syncs, which gives them too. */
  async #giveVotes(): Promise<void> {
    if (this.#closed) return
    if (this.#silentSinceMs !== null && this.#aloneIn() <= 0) { await this.#voteOnLinks(); this.#scheduleVoteDue(); return }
    if (!this.#pushed || !this.session.online || this.#syncing !== null || this.#syncError !== null || this.session.outside !== null) { this.#kick(0); return }
    await this.#publishVotes()
    if (this.#closed) return
    this.#emitStatus()
    this.#scheduleVoteDue()
    this.#scheduleCheckpointDue()
  }

  #lookingAtVotes = false
  /** Entries came, by whichever way: a voter lists and closes them soon. */
  #entriesCame(): void {
    if (this.#lookingAtVotes || this.#intervalMs === 0) return
    this.#lookingAtVotes = true
    queueMicrotask(() => {
      this.#lookingAtVotes = false
      if (!this.#closed && this.session.signsFinality) this.#scheduleVoteDue()
    })
  }

  #detachAsk: (() => void) | null = null
  #detachSequence: (() => void) | null = null
  /** The batch of each domain this device last set out to give the service. */
  readonly #given = new Map<string, string>()

  /**
   * A batch this device certified reaches everybody else through the service, and one that settles no
   * entry (it closes a window) comes with nothing else to sync. One member after another looks whether
   * the service still lacks it, so usually the first one alone gives it. Once for each batch: a
   * certificate the service refuses waits for the next sync.
   */
  #giveCertificate(domain: string): void {
    const owed = this.session.owedCertificate(domain)
    if (this.#closed || owed === null || this.#given.get(domain) === owed.head) return
    this.#given.set(domain, owed.head)
    this.#due.in(`batch ${owed.head}`, Math.min(owed.member, 10) * 100, () => {
      // The sync under way may give it
      void (this.#syncing ?? Promise.resolve()).then(() => { if (!this.#closed && this.session.owedCertificate(domain) !== null) this.#kick(0) }, () => undefined)
    })
  }

  /**
   * A checkpoint this owner or admin device owes but `minIntervalMs` held back, or that waits for the domain to
   * be quiet, falls due with time alone, and a device that syncs on the service's notices hears of no such
   * thing: after a burst of writes it would publish nothing until the next one, and every new device would
   * fold the burst. One timer syncs when the earliest such domain's falls due.
   */
  #scheduleCheckpointDue(): void {
    let delay = Number.POSITIVE_INFINITY
    if (this.#intervalMs > 0 && this.#checkpointEvery > 0 && this.session.online && this.#signsStates() && !this.#allReplay()) {
      const nowMs = (this.#openOptions.now ?? Date.now)()
      for (const domain of [AUTHORITY_DOMAIN, ...this.session.domains.map(d => d.domain)]) {
        const owed = this.#checkpointOwed(domain), spaced = this.#lastCheckpoint(domain).atMs + this.#checkpointSpacing(owed) - nowMs
        const wait = owed !== null ? spaced : Math.max(spaced, this.#quietIn(domain) ?? Number.POSITIVE_INFINITY)
        if (wait > 0) delay = Math.min(delay, wait + 50)
      }
    }
    if (Number.isFinite(delay)) this.#due.in('checkpoint', delay, () => { this.#kick(0) })
  }

  /** How soon the log's voters answer whoever waits for an entry (null: nothing here is ever final). */
  #quietMs(): number | null {
    let out: number | null = null
    for (const d of this.session.peerDomains().map(x => x.domain)) {
      const { policy, sequence } = this.session.finality(d)
      const quiet = policy?.quietMs ?? sequence?.policy?.windowMs
      if (quiet !== undefined) out = Math.min(out ?? quiet, quiet)
    }
    return out
  }

  /**
   * Whether the last sync left work undone: writes not yet settled, an error, a missing key or one it owes, a domain
   * behind the service's kept history or a checkpoint waiting for this device's own writes, or a fold
   * waiting for content or a fault.
   */
  #waiting(): boolean {
    return this.#syncError !== null || this.session.outside?.waits === true || this.session.pendingCount > this.session.waitingCount || this.#missingKeys().length > 0 || this.#owedKeys.length > 0 || this.session.settlingOwnWrites ||
      (this.#checkpointTrust !== 'none' && this.session.prunedBehind().some(d => this.#readable(d))) ||
      // A step left pending for a late claim is no work undone: the claim, or the user, moves it
      [...this.session.interruptedFolds.values()].some(i => i.reason !== 'derivation-pending')
  }

  /** The group keys this device waits for (`LogApplicationStatus.missingKeys`). */
  #missingKeys(): { readonly group: string; readonly epoch: string }[] {
    const out = new Map<string, { readonly group: string; readonly epoch: string }>()
    const add = (group: string, epoch: string) => { out.set(`${group}@${epoch}`, { group, epoch }) }
    // A fact of a group it is entitled to that it stopped reading at
    for (const { group, epoch } of this.session.awaitingKeys.values()) if (this.session.authority === null || this.holdsGroup(group)) add(group, epoch)
    const registers = this.session.authority?.latest().registers
    // The current epoch of every group it is entitled to: what it reads and writes next is under
    // that key (an empty domain held for its checkpoint is not read until it comes)
    if (registers !== undefined) {
      for (const [group, g] of registers.groups) {
        if (this.session.getGroupKey(group, g.currentEpoch) === null && this.holdsGroup(group)) add(group, g.currentEpoch)
      }
    }
    // Its own writes, queued until it holds the key they go out under
    for (const { group, epoch } of this.session.writesAwaitingKeys) add(group, epoch)
    return [...out].sort(([x], [y]) => x < y ? -1 : 1).map(([, key]) => key)
  }

  /** What a session that syncs still lacks: when it is another thing than before, something moved. */
  #waitingFor(): string {
    return JSON.stringify([this.#missingKeys(), this.#owedKeys.map(t => t.id), this.session.settlingOwnWrites, this.session.prunedBehind(), [...this.session.interruptedFolds].map(([domain, i]) => [domain, i.reason, i.factId])])
  }

  /** Syncs in a row that left something waiting and moved nothing (`#waitDelay`). */
  #waitStreak = 0

  /**
   * The wait before the next sync while something waits: the first `WAIT_PROMPT_TRIES` come one
   * interval apart, so writes go out soon after a short outage, then each waits twice as long, up
   * to a minute (five in a hidden tab with nothing to send). What moves it starts it over: a
   * notice, a write, a key, a state that changed, the network or the tab coming back. A checkpoint
   * that waits for this device's own writes is taken when that wait ends, however long the next one is.
   */
  #waitDelay(): number {
    const quiet = this.#visibilityDocument?.visibilityState === 'hidden' && this.session.pendingCount + this.session.rewritesDue === 0 && this.#settleWaiters.size === 0
    const delay = backoffMs(Math.max(0, Math.min(this.#waitStreak++, 30) - WAIT_PROMPT_TRIES + 1), { baseMs: this.#intervalMs, maxMs: quiet ? 300_000 : 60_000, jitter: 0 })
    const due = (this.session.ownWritesDueAt ?? 0) - this.#clock()
    return due > 0 ? Math.min(delay, due) : delay
  }

  readonly #clock: () => number

  /** When this device last asked the service for all domains. */
  #lookedAt = Number.NEGATIVE_INFINITY
  /** When its stream last brought something. */
  #heardAt = Number.NEGATIVE_INFINITY

  /** The service said the log is gone (`LogApplicationStatus.hostGone`): nothing is asked until someone asks. */
  #hostGone = false

  /** Somebody wrote: sync now, or once more. Whoever waits for a sync asked for before doesn't wait for it. */
  #wrote(): void {
    this.#waitStreak = 0
    if (this.#syncing !== null && !this.#closed && !this.#hostGone) { this.#idleStreak = 0; this.#syncAgain = true } else this.#kick(0)
  }

  /** Something may have moved what waits: sync now, and try again soon if it did not. */
  #moved(): void {
    this.#waitStreak = 0
    this.#kick(0)
  }

  #hosts: HostChoice | null = null

  /** Where the log is kept, as its authority lists it; null where it has only the host it was opened at. */
  get hosts(): readonly LogHost[] | null { return this.session.authority?.latest().registers.hosts ?? null }

  /**
   * Keep another copy of all of the log at the host with this address (needs `govern`; where a rule asks others it is proposed, and this is called again once
   * that applied). The host fetches it from the others by itself. Called again, it tells a host that wasn't there the last time.
   * Without an address it is the host in use: one that lost the log (`status.hostMissing`) gets it back from this device, which seals the keys again
   * for members whose lockboxes went with it. That takes a device with the log's history that may give it (`status.canRestoreHost`).
   * With `keeps: 'content'` it is a place that has public content by its hash, for all logs: devices ask it for images without saying which log
   * they read, and for whatever the other hosts lack. It gets nothing of the log.
   */
  async addHost(address?: string, { keeps = 'all' }: { readonly keeps?: LogHost['keeps'] } = {}): Promise<LogProposalResult | null> {
    if (address === undefined || (address === this.session.host?.url && keeps === 'all')) {
      if (!(await this.session.restoreHost()).restored) return null
      this.#serviceLostKeys()
      await this.sync()
      return null
    }
    const first = this.#firstHost(), list = await import('./log-host-list.js'), change = await list.hostAdded(this.session, first, address, keeps)
    const proposed = change === null ? null : await this.#say([change])
    if (proposed === null && keeps === 'all') await list.begin(this.session, this.genesis, first.at!(address))
    await this.#chooseHosts()
    return proposed
  }

  /** Keep no copy at that host any more: it leaves the list, and deletes what it has. Throws where it is listed no longer and didn't answer: called again, it is asked again. */
  async removeHost(address: string): Promise<LogProposalResult | null> {
    const first = this.#firstHost(), list = await import('./log-host-list.js'), had = this.hosts?.find(h => h.address === address), change = list.hostRemoved(this.session, first, address)
    const proposed = change === null ? null : await this.#say([change])
    if (proposed === null && had?.keeps !== 'content') await list.deleteCopy(this.session, first.at!(address))
    return proposed
  }

  /** How each host's copy stands to the others': whether it is whole, or what it lacks. */
  async hostStates(): Promise<readonly HostState[]> {
    return (await import('./log-host-list.js')).hostStates(this.session, this.#firstHost(), this.#openOptions.hosts?.patienceMs)
  }

  /**
   * What another copy of the log would take (needs `govern`), to say before somebody adds a host: the log's own bytes, and apart from them the images
   * that its programs name, which a host keeps once for all its logs. `bytes` is null for an image whose size nobody knows.
   */
  async copySize(): Promise<CopySize> {
    return (await import('./log-host-list.js')).copySize(this.session)
  }

  /** Delete the log at every host that has it (needs `govern`). Devices keep what they have. Gives the hosts that didn't do it, with why: called again, they are asked again. */
  async deleteLog(): Promise<readonly { readonly address: string; readonly error: string }[]> {
    return (await import('./log-host-list.js')).deleteEverywhere(this.session, this.#firstHost())
  }

  #firstHost(): LogServiceApi {
    const { host } = this.#openOptions
    if (host == null) throw new Error('SESSION_NO_HOST')
    return host
  }

  /** Once the log has another host than the one it was opened at, this device goes there where that one fails it. A log with one host costs nothing. */
  async #chooseHosts(): Promise<void> {
    const first = this.#openOptions.host ?? null, { hosts } = this.#openOptions
    if (this.#hosts !== null || first?.at === undefined || [...this.session.hosts, ...hosts?.also ?? []].every(url => url === first.url)) return
    const { HostChoice } = await import('./log-host-choice.js')
    if (this.#hosts === null && !this.#closed) this.session.watchHost(this.#hosts = new HostChoice(this.session, first, hosts))
  }

  /** `ask`, and where the host in use fails it, the same at the next one that answers. */
  async #atSomeHost<T>(ask: () => Promise<T>): Promise<T> {
    for (;;) {
      const { host } = this.session
      try { return await ask() } catch (err) { if (!await this.#wentOn(host, err)) throw err }
    }
  }

  /** Whether this device is at another host than `host`, which failed it with `err`. */
  async #wentOn(host: LogServiceApi | null, err: unknown): Promise<boolean> {
    await this.#chooseHosts()
    if (this.#hosts === null || (this.session.host === host && !await this.#hosts.failed(err))) return false
    this.#atOtherHost()
    return true
  }

  /** This device is at another host: everything is asked and given there anew. */
  #atOtherHost(): void {
    this.#serviceLostKeys()
    this.#keysAsked = ''
    this.#kick(0)
  }

  /** The page or its user asks for the service: also one that said the log is gone is asked again. */
  #asked(): void {
    this.#hostGone = false
    this.session.mayLack()
    this.#moved()
  }

  #failed(err: unknown): void {
    this.#noteRetryAfter(err)
    this.#syncError = err instanceof Error ? err.message : String(err)
    if (!/^LOG_GONE\b/u.test(this.#syncError)) return
    this.#hostGone = true
    this.#due.drop('sync')
    this.#signalWatchStop?.abort()
    for (const w of [...this.#settleWaiters.keys()]) w()
  }

  /** What a wait for the service ends with once the log is gone: the service's own words. */
  #goneError(): Error {
    return new Error(this.#syncError !== null && /^LOG_GONE\b/u.test(this.#syncError) ? this.#syncError : 'LOG_GONE')
  }

  #fallbackDelay(): number {
    if (this.#waiting()) { this.#idleStreak = 0; return this.#waitDelay() }
    this.#waitStreak = 0
    if (this.#visibilityDocument?.visibilityState === 'hidden') return 300_000
    return backoffMs(Math.min(this.#idleStreak++, 30), { baseMs: this.#intervalMs, maxMs: 60_000, jitter: 0 })
  }

  readonly #visibilityChanged = (): void => {
    if (this.#visibilityDocument?.visibilityState === 'visible') { this.session.mayLack(); this.#moved(); this.#signalRetryNow?.() }
    else {
      // A hidden page may be ended at any moment
      void this.session.showVotes().catch(() => undefined)
      if (!this.#pushed && !this.#waiting() && this.#due.has('sync')) {
        this.#due.drop('sync')
        this.#kick(this.#fallbackDelay())
      }
    }
  }

  /** Hold requests until a refusal's Retry-After has passed, counted from when the refused request was sent (`from`). */
  #noteRetryAfter(err: unknown, from = Date.now()): void {
    const ms = (err as { retryAfterMs?: unknown } | null)?.retryAfterMs
    if (typeof ms === 'number' && Number.isFinite(ms) && ms > 0) this.#retryAt = Math.max(this.#retryAt, from + ms)
  }

  #foregroundPush: Promise<void> | null = null
  #pushAgain = false
  /** The cycle waits for the writes that are going out, and for none after them. */
  #cycleEnds = false

  /** A slow read must not hold up an accepted write. Keep the normal follow-up
   * cycle for catch-up, key changes and settlement. Only new writes wake a
   * second batch, so a failed submission cannot spin on its own. */
  #publicationDue(): void {
    this.#hostGone = false
    this.#wrote()
    const from = Date.now(), stream = this.#signalWatchStop
    // Another stream finds out what this one kept back. A voter mustn't close a time over it
    if (this.#pushed) this.#due.in('own notice', OWN_NOTICE_MS, () => { if (this.#heardAt < from && this.session.pendingCount === 0) stream?.abort() })
    if (this.#syncing === null || this.#closed || this.#paused || !this.#wantOnline || this.#needsBoot || this.#retryAt > Date.now()) return
    if (this.#cycleEnds) { this.#syncAgain = true; return }
    if (this.#foregroundPush !== null) {
      this.#pushAgain = true
      return
    }
    this.#foregroundPush = this.session.publishPending().then(result => {
      const first = result.rejected[0]
      if (first) this.#syncError = first.code
    }).catch((err: unknown) => {
      this.#failed(err)
    }).finally(() => {
      this.#foregroundPush = null
      if (this.#pushAgain) {
        this.#pushAgain = false
        if (this.session.pendingCount > 0 && !this.#hostGone) this.#publicationDue()
      }
      if (!this.#closed) this.#emitStatus()
    })
  }

  /** Sync after `delayMs` (sooner if one is already due sooner). */
  #kick(delayMs: number, deferredAt?: number): void {
    if (this.#closed || this.#hostGone) return
    if (delayMs === 0) this.#idleStreak = 0
    if (this.#syncing !== null) {
      if (delayMs === 0) this.#syncAgain = this.#unfinished = true
      return
    }
    if (delayMs > 0 && this.#due.has('sync')) return
    this.#due.drop('sync')
    this.#due.in('sync', Math.max(delayMs, this.#retryAt - Date.now()), () => {
      // Only a routine poll may yield. Pushes, reconnects, unsent writes,
      // explicit sync and settlement deadlines must keep making progress.
      if (delayMs > 0 && this.session.foregroundBusy && !this.#waiting() && !this.#settleWaiters.size) {
        const since = deferredAt ?? Date.now()
        if (Date.now() - since < 250) { this.#kick(25, since); return }
      }
      void this.#cycle()
    }, { awaited: true })
  }

  #checking = false
  /** Whether it was looked once whether the device has room for the history (`LogSession.makeRoom`). */
  #roomMade = false

  /** Give the log its interpreter and heavy builtins if it lacks them (`LogSession.carryInterpreter`, `LogSession.carryBuiltins`), and check the states taken on others' signatures (`LogSession.checkBases`), in a while and beside everything else. One that fails is tried again after a later sync. */
  #checkSoon(): void {
    const { checkAfterMs = CHECK_AFTER_MS } = this.#openOptions.checkpoints ?? {}
    if (this.#checking || this.#closed || (this.#roomMade && this.session.entriesUnchecked() === 0 && !this.session.owesInterpreter && !this.session.owesBuiltins)) return
    const check = async (): Promise<void> => {
      if (this.#closed) return
      this.#roomMade = true
      await this.session.makeRoom()
      if (this.session.online) {
        await this.session.carryInterpreter()
        await this.session.carryBuiltins({ getWasmBytes: () => this.builtins.bytes('chronolog:sqlite') })
        await this.session.checkBases()
      }
    }
    this.#checking = true
    this.#due.in('check', checkAfterMs, () => {
      void check().catch(() => undefined).finally(() => { this.#checking = false; if (!this.#closed) this.#emitStatus() })
    })
  }

  /**
   * True when the recent boot answer already holds checkpoint offers / first-page deltas for every
   * newly readable held domain (e.g. right after `unlockWith(keyring)`), avoiding a redundant full
   * `/boot` round trip and re-download of all authority entries and reducer modules.
   */
  #canReuseLastBootForCheckpoints(): BootResponse | null {
    const last = this.session.lastBootResponse
    if (last === null || this.#lastBootAtMs === 0 || Date.now() - this.#lastBootAtMs > 60_000) return null
    const due = this.session.peerDomains().map(spec => spec.domain)
      .filter(domain => this.session.heldForCheckpoint(domain) && this.#takes(domain))
    if (due.length === 0) return null
    for (const domain of due) {
      if (!Object.hasOwn(last.bestCheckpoints, domain)) return null
    }
    return last
  }

  async #runSync(boot: boolean): Promise<void> {
    // Manual syncs, queued writes and reconnect kicks must respect the same deadline as timers.
    while (!this.#closed && this.#retryAt > Date.now()) {
      await new Promise<void>(resolve => {
        const done = () => { clearTimeout(timer); this.signal.removeEventListener('abort', done); resolve() }
        const timer = setTimeout(done, Math.min(2_147_483_647, this.#retryAt - Date.now()))
        this.signal.addEventListener('abort', done, { once: true })
      })
    }
    if (this.#closed) return
    const asked = this.#allKeysAsked
    this.#allKeysAsked = false
    if (!this.session.online) { this.#silent(); await this.#onLinks(!asked); return }
    const known = this.session.outside !== null, { host } = this.session
    let adding = false, answered = false, lookedMs = Date.now()
    this.#deliveryAhead = true
    // One that opens the session delivers everything too: nobody else saw this change just now
    const inTurnOnly = !asked && !this.#needsBoot
    try {
      // Known to be outside: its standing says when that is over, and costs less than a boot that is refused
      if (this.session.outside !== null && !(await this.session.standing()).reads) {
        // A restored log may not know this device yet, though it governs: its entries show that
        adding = this.session.owesRestored
        if (adding) await this.#addToRestored()
        adding = false
        if (!(await this.session.standing()).reads) { this.#syncError = null; return }
      }
      // Only this pass can reuse the boot answer. Notices during it schedule a fresh pass;
      // explicit syncs and timer polls must still discover writes without a notice.
      let afterBoot: BootResponse | undefined
      let reusedBoot = false
      if (boot) {
        const reused = !this.#needsBoot ? this.#canReuseLastBootForCheckpoints() : null
        if (reused !== null) {
          reusedBoot = true
          // Install checkpoints / first-page deltas from the recent boot without re-fetching `/boot`,
          // leaving `afterBoot` undefined so `syncWithHost` below still pulls any entries written since.
          const due = this.session.peerDomains().map(spec => spec.domain)
            .filter(domain => this.session.heldForCheckpoint(domain) && this.#takes(domain))
          const res = await this.#startFromBootCheckpoints(reused)
          if (res?.installing === undefined) {
            await Promise.all(due.filter(domain => !this.session.heldForCheckpoint(domain)).map(domain => this.session.catchUpFromBoot(reused, domain)))
          }
        } else {
          const { response } = await this.#bootFromHost()
          afterBoot = response
          this.#needsBoot = false
        }
      }
      const waited = this.#waitingFor()
      await this.#hearFirst()
      // The stream tells of every change. But a connection can be dead without anybody noticing: now and then all is looked at
      if (asked || !this.#pushed || Date.now() - this.#lookedAt >= CHANGE_SYNC_LINKED_MS) { this.session.mayLack(); this.#lookedAt = Date.now() }
      // The notice of a box can be lost like any other: while a key is missing the timer asks for it again
      const keepBoxless = reusedBoot || this.#keepBoxlessOnce || (this.#pushed && !asked && this.#missingKeys().length === 0)
      this.#keepBoxlessOnce = false
      let res = await this.session.syncWithHost(afterBoot, { told: true, keepBoxless })
      if (this.session.outside !== null) { this.#heardOutside(known); return }
      // The service no longer keeps history some domain had not read (its retention): start those
      // domains again from the newest checkpoint, then go on from there. So with those that lack content,
      // and those at a step this device can't finish that others did
      const behind = [...new Set([...this.session.prunedBehind(), ...this.session.domains.flatMap(({ domain }) => this.session.lacksContent(domain) ? [domain] : []), ...await this.#finishedElsewhere()])]
      if (behind.length > 0 && this.#checkpointTrust !== 'none') {
        const { response } = await this.session.bootFromHost({ beforeCatchUp: answer => this.#startFromCheckpoints(answer, new Set(behind)) })
        res = await this.session.syncWithHost(response, { told: true })
      }
      this.session.settlingOnly(new Set(behind))
      this.#reading?.end()
      this.#reading = null
      await this.#addToRestored()
      if (this.can('govern')) for (const { domain, ids, height } of this.session.entriesToForget()) await this.#forget(domain, ids, height)
      await this.session.finishCheckpoints()
      await this.#checkpointIfDue()
      this.#scheduleOutbox()
      await this.#renewChanges()
      await this.#signRights()
      await this.#ensureWrapKey()
      lookedMs = Date.now()
      // Writes the service kept back under an expired epoch (`EPOCH_EXPIRED`) go out under the new one at once
      if (await this.#rotateStale(inTurnOnly && this.session.pendingCount === 0) && this.session.pendingCount > 0) this.#kick(0)
      const delivery = this.#deliverKeys(null, inTurnOnly)
      this.#deliveryAhead = false
      // Keys that do not go out hold up nothing else this sync does
      let undelivered: unknown = null
      await within(KEY_WORK_PATIENCE_MS, delivery).catch((err: unknown) => {
        if ((err as { status?: unknown } | null)?.status === 429) throw err
        undelivered = err ?? new Error('KEYS_NOT_DELIVERED')
      })
      // What waited (put offline, or refused) goes in few requests, not one per root
      const waiting = [...this.#unpublished]
      for (let i = 0; i < waiting.length; i += PUBLISH_ROOTS_PER_REQUEST) {
        const roots = waiting.slice(i, i + PUBLISH_ROOTS_PER_REQUEST)
        await this.session.publishContent(roots)
        for (const root of roots) this.#unpublished.delete(root)
      }
      if (!this.#unpublished.size) this.#contentPublishError = null
      await this.session.askNamed()
      // Keys that arrived let the next pass read and send what waited for them. A device that is no
      // member yet has none sealed to it, and one joining gets its first keys in the join's answer:
      // neither asks for any (the join's own sync asks for what the answer did not bring)
      this.#keysAsked = this.#missingKeys().map(k => `${k.group}@${k.epoch}`).join()
      if (this.isMember() && this.#joining === 0 && (await this.session.fetchGroupKeys()) > 0) { this.#waitStreak = 0; this.#kick(0) }
      await this.#askToSign()
      const { signersAsks, signers, takeovers } = this.#signersDesk.regs()
      // Without these there is nothing to answer, to count or to say yes to
      if (signersAsks.size > 0 || signers.former.some(({ number }) => standsAlone(signers, number) && !takeovers.has(String(number)))) await (await devices()).tendSigners(this.#devicesDesk)
      // Only `status.confirm` waits for that code: a sync that stopped for it would hold back everything after it
      if (this.#deviceActs === null && this.#onlySignedIn()) this.#deviceActsComing ??= devices().then(acts => {
        if (this.#closed || this.#deviceActs !== null) return
        this.#deviceActs = acts
        this.#emitStatus()
      }).catch(() => undefined).finally(() => { this.#deviceActsComing = null })
      this.#lastSyncAtMs = Date.now()
      this.#checkSoon()
      this.#silentSinceMs = null
      if (res.pulledCount + res.pushedCount > 0 || this.#waitingFor() !== waited) this.#waitStreak = 0
      answered = true
      await this.#chooseHosts()
      if (await this.#hosts?.served() === true) this.#atOtherHost()
      this.#syncError = res.rejected.length > 0 ? `${res.rejected[0]!.code}${res.rejected[0]!.reason !== undefined ? `: ${res.rejected[0]!.reason}` : ''}` : this.#historyLost()
      // A loop that ended because the log was gone, or the service spoke another protocol
      if (this.#relayWanted()) this.#startSignalLoop()
      if (undelivered !== null) this.#failed(undelivered)
    } catch (err) {
      if (this.session.outside === null && await this.#wentOn(host, err)) return
      // Refused because it does not read the log is no fault: `status.standing` says it
      if (this.session.outside === null || adding) { this.#failed(err); this.#silent(); await this.#onLinks(!asked) }
      else this.#heardOutside(known)
      // It answered: what a program needs is nowhere
      answered = this.#syncError?.startsWith('CONTENT_MISSING:') === true
    } finally {
      this.#deliveryAhead = false
      // What this pass brought and left for a later turn (what failed keeps the timer, `#waiting`)
      if (inTurnOnly) this.#lookLater(lookedMs)
      if (answered) this.#heardAll()
      for (const w of [...this.#settleWaiters.keys()]) w()
      this.#hearSoon()
      this.#emitStatus()
    }
  }

  /** Since when the service has given no answer, by the first of the tries that failed since the last one it gave; null: it answers. */
  #silentSinceMs: number | null = null
  #silent(): void { this.#silentSinceMs ??= this.#clock() }

  /**
   * In how many ms those who sign may go on without the service. Others may have given it entries that this device hasn't got:
   * whoever closed their time after one failed request would shut them out. A log that has no service waits for none.
   */
  #aloneIn(): number { return this.session.host !== null ? (this.#silentSinceMs ?? this.#clock()) + SERVICE_SILENT_MS - this.#clock() : 0 }

  /** What a sync does beside asking the service, where that gives no answer. Those linked to this device have it at once; with nobody linked it all waits for the service. */
  async #onLinks(inTurnOnly: boolean): Promise<void> {
    if (this.#closed || this.session.authority === null || (this.#mesh?.list().length ?? 0) === 0) return
    try {
      await this.#renewChanges()
      await this.#ensureWrapKey()
      const lookedMs = Date.now()
      await this.#rotateStale(inTurnOnly)
      await this.#deliverKeysNow(null, false, inTurnOnly)
      if (inTurnOnly) this.#lookLater(lookedMs)
    } catch (err) { if (!this.#closed) this.#failed(err) }
    await this.#voteOnLinks()
  }

  /**
   * Without the service the log becomes final by the votes that go from device to device. A device that hears
   * from nobody gives none: it would close a time in which others wrote what it doesn't know.
   */
  async #voteOnLinks(): Promise<void> {
    if (!this.#closed && this.session.signsFinality && this.#aloneIn() <= 0) await this.#publishVotes()
  }

  async #publishVotes(): Promise<void> {
    try { await this.session.publishVotes(); await this.session.publishBatches() } catch (err) { if (!this.#closed) this.#failed(err) }
  }

  /**
   * Start each empty domain from the boot answer's checkpoint: fetch its bundle (its parts, in
   * order) and hand it to the session, which checks it against the sequencer's certificates and the
   * claimer's role. A refused or missing checkpoint leaves the domain to replay from the genesis.
   */
  #readingCheckpoints = 0

  /** By domain, the newest signed state this device has gone to past a step it couldn't finish. */
  readonly #wentOnFrom = new Map<string, number>()

  /**
   * The domains where this device stands at a step it can't finish and a signed state covers that step: others finished it,
   * and this device goes on from their state, as one that is new to the log would.
   */
  async #finishedElsewhere(): Promise<readonly string[]> {
    if (this.#checkpointTrust === 'none' || this.session.host === null) return []
    const found: string[] = []
    for (const [domain, stop] of this.session.interruptedFolds) {
      const at = stop.reason === 'host-fault' && stop.factId !== undefined ? this.session.knownFact(domain, stop.factId)?.head.at : undefined
      if (at === undefined || at === null || !this.#readable(domain)) continue
      // A service that doesn't answer now is asked again by the next sync
      const latest = await this.session.host.getLatestCheckpoint(this.logId, domain, this.session.reader(domain)).catch(() => null)
      if (latest?.bundle === undefined || latest.throughMs < at || latest.throughMs <= (this.#wentOnFrom.get(domain) ?? Number.NEGATIVE_INFINITY)) continue
      this.#wentOnFrom.set(domain, latest.throughMs)
      found.push(domain)
    }
    return found
  }

  /**
   * Why domains here lack history nobody gives this device any more: the service dropped it, and no
   * checkpoint took its place. What they show is not what the log holds, so it is an error, never
   * just an empty or an older state. Null when none does.
   */
  #historyLost(): string | null {
    const lost = this.session.prunedBehind().filter(d => this.#readable(d) && !this.session.settlesOwnWrites(d))
    if (lost.length === 0) return null
    const why = this.#checkpointTrust === 'none' ? 'this session takes no checkpoints (`checkpoints.trust`)' : lost.flatMap(d => this.checkpointNotes.get(d) ?? []).join(', ') || 'none is offered'
    return `HISTORY_PRUNED: the service dropped history of ${lost.join(', ')} that this device never read, and no checkpoint replaces it here: ${why}`
  }

  /** The background read and install of a boot answer's checkpoints (`#startFromBootCheckpoints`), while one runs. */
  #checkpointRun: Promise<void> | null = null

  /**
   * Start each held domain from a boot's checkpoint without holding up the boot, nor the sync that
   * booted: the log is current (and the device can write) once the authority and the domains it
   * holds are, while the checkpoint's bundle is read and installed in the background. The domains
   * stay held until then, so their data still arrives checkpoint-first: what the answer carried
   * past the checkpoint, and the pull after it, follow the install (`LogSession.catchUpFromBoot`).
   * A boot that reads no bundle starts and releases its domains at once.
   */
  async #startFromBootCheckpoints(response: BootResponse): Promise<void | { readonly installing: Promise<void> }> {
    if (this.#checkpointTrust === 'none') return
    void this.#showPictures(response)
    const reads = Object.entries(response.bestCheckpoints).some(([domain, cp]) => cp !== null && cp.bundle !== undefined &&
      this.session.heldForCheckpoint(domain) && this.session.checkpointBaseOf(domain) === undefined)
    // What it shows stays until all of the newer state is here, and then goes over to it at once
    const ahead = new Set(this.session.signedAhead(response).filter(domain => this.#readable(domain)))
    if (ahead.size > 0) await this.#startFromCheckpointsNow(response, ahead)
    if (!reads) return this.#startFromCheckpoints(response)
    // One read at a time: a held domain it leaves readable is due again once it ends
    if (this.#checkpointRun !== null) return { installing: this.#checkpointRun }
    const held = this.session.peerDomains().map(spec => spec.domain).filter(domain => this.session.heldForCheckpoint(domain))
    let caughtUpCleanly = true
    const run = (async () => {
      const release = new Set<string>()
      try {
        await this.#startFromCheckpoints(response, undefined, release)
      } catch (err) {
        caughtUpCleanly = false
        if (this.#closed) return
        this.#failed(err)
      }
      await Promise.all(held.map(async domain => {
        if (this.#closed) return
        if (!release.has(domain)) { caughtUpCleanly = false; return }
        try { await this.session.catchUpFromBoot(response, domain) } catch (err) {
          caughtUpCleanly = false
          if (!this.#closed) this.#failed(err)
        }
        if (!this.#closed) this.#released(domain)
      }))
    })()
    this.#checkpointRun = run.finally(() => {
      this.#checkpointRun = null
      if (this.#closed) return
      this.#emitStatus()
      if (this.#hostGone) return
      // Only trigger a follow-up sync cycle when a checkpoint install failed, another held domain
      // became readable, local writes are queued, or a notice arrived while installing; otherwise
      // `catchUpFromBoot` already brought every newly released domain up to date.
      if (!caughtUpCleanly || this.#checkpointDue() || this.session.pendingCount > 0 || this.#syncAgain) {
        void this.#cycle()
      } else {
        this.#scheduleVoteDue()
        this.#scheduleCheckpointDue()
        if (this.#intervalMs > 0 && !this.#pushed && this.#syncing === null && !this.#due.has('sync')) {
          this.#kick(this.#fallbackDelay())
        }
      }
    })
    return { installing: this.#checkpointRun }
  }

  /**
   * Hand the page the pictures beside the checkpoints it starts from: those that the log's signers named, by the steps and votes in the same answer.
   * Nothing waits for them, and without them it draws from the state.
   */
  async #showPictures({ bestCheckpoints }: BootResponse): Promise<void> {
    const { onPictures } = this.#openOptions, steps = bestCheckpoints[AUTHORITY_DOMAIN]?.steps
    if (onPictures === undefined) return
    const pictures = await Promise.all(Object.entries(bestCheckpoints).map(async ([domain, checkpoint]) => {
      if (checkpoint?.picture === undefined || checkpoint.domain !== domain || !this.session.heldForCheckpoint(domain) || !this.#readable(domain)) return null
      this.#readingCheckpoints += 1
      try {
        return await signedPicture(await this.session.signedRoot(checkpoint, steps), this.logId, domain, checkpoint.picture, ref => this.content.get(ref))
      } catch { return null } finally { this.#readingCheckpoints -= 1 }
    }))
    const found = pictures.filter(picture => picture !== null)
    if (found.length > 0 && !this.#closed) onPictures({ by: 'page', pictures: found })
  }

  /** `release`: takes the domains whose hold can end now, and leaves that to the caller (`LogSession.catchUpFromBoot`). */
  async #startFromCheckpoints(response: BootResponse, rebase?: ReadonlySet<string>, release?: Set<string>): Promise<void> {
    if (this.#checkpointTrust === 'none') return
    this.#readingCheckpoints += 1
    let sealed: ReadonlyMap<string, BootCheckpoint> = new Map()
    try {
      sealed = await this.#startFromCheckpointsNow(response, rebase)
    } finally {
      this.#readingCheckpoints -= 1
      // Tried with the domain readable (installed, refused or none offered): the domain reads on
      // from here, and from the linked peers too. One this device cannot read yet stays held until its key arrives,
      // unless it votes on it: then it starts from no state, and takes the sealed entries.
      for (const spec of this.session.peerDomains()) {
        if (!this.#takes(spec.domain) || !this.session.heldForCheckpoint(spec.domain)) continue
        // Its key came only after the bundle had been read without it: held for the next round, which opens it
        const unread = sealed.get(spec.domain)
        if (unread !== undefined && this.#opens(unread)) continue
        // Released with no checkpoint under it: the domain replays from its genesis
        if (this.session.checkpointBaseOf(spec.domain) === undefined) perfCount('session.checkpoint.replayFromGenesis')
        if (release !== undefined) { release.add(spec.domain); continue }
        this.session.holdForCheckpoint(spec.domain, false)
        this.#released(spec.domain)
      }
    }
  }

  /** `domain` is held for no checkpoint any more: the linked peers bring what it lacks, too. */
  #released(domain: string): void {
    this.#peerOffers.delete(domain)
    this.#mesh?.reconcileDomain(domain)
  }

  /**
   * Keep published checkpoints as starting points for reads of the past (`readViewAt`): fetch each
   * bundle and hand it to the session, which checks it as it checks a checkpoint to start from. A
   * read at or after one starts from it rather than from the genesis, and a read at its exact cut
   * (`{ atMs: checkpoint.throughMs }`) is served even before this device's own checkpoint.
   * Returns the domains kept and the ones refused, with why.
   */
  async keepPastCheckpoints(checkpoints: readonly BootCheckpoint[]): Promise<{ readonly kept: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
    const candidates: { checkpoint: BootCheckpoint; bundle: Uint8Array }[] = []
    const refused: { domain: string; reason: string }[] = []
    for (const checkpoint of checkpoints) {
      if (checkpoint.bundle === undefined) { refused.push({ domain: checkpoint.domain, reason: 'CHECKPOINT_BUNDLE_UNAVAILABLE' }); continue }
      try {
        const bundle = await this.#readBundle(checkpoint, false)
        if (bundle === null) throw new Error('CHECKPOINT_BUNDLE_UNAVAILABLE')
        candidates.push({ checkpoint, bundle })
      } catch (err) {
        refused.push({ domain: checkpoint.domain, reason: err instanceof Error ? err.message : String(err) })
      }
    }
    const res = await this.session.addPastCheckpoints(candidates)
    return { kept: res.kept, refused: [...refused, ...res.refused] }
  }

  /** Whether this device holds what opens `checkpoint`'s bundle: the key of each sealed part's epoch. */
  #opens(checkpoint: BootCheckpoint): boolean {
    return (checkpoint.bundle?.refs ?? []).every(ref => !isPrivateContentReference(ref) || ref.group === undefined || this.session.getGroupKey(ref.group, ref.epoch)?.epoch === ref.epoch)
  }

  /** Returns the checkpoints it could not read and had no key for when it began to. */
  async #startFromCheckpointsNow(response: BootResponse, rebase?: ReadonlySet<string>): Promise<ReadonlyMap<string, BootCheckpoint>> {
    const sealed = new Map<string, BootCheckpoint>()
    const results = await Promise.all(Object.entries(response.bestCheckpoints).map(async ([domain, cp]) => {
      if (cp === null || cp.bundle === undefined) return
      // A held domain starts from it though it holds what this device wrote while it waited
      if (rebase !== undefined ? !rebase.has(domain) : ((this.session.holdsFacts(domain) && !this.session.heldForCheckpoint(domain)) || this.session.checkpointBaseOf(domain) !== undefined)) return
      if (rebase !== undefined && cp.throughMs <= (this.session.checkpointBaseOf(domain)?.throughMs ?? -1)) return
      const opened = this.#opens(cp)
      try {
        const bundle = await perfTimeAsync('session.checkpoint.read', () => this.#readBundle(cp, false))
        if (bundle === null) throw new Error('CHECKPOINT_BUNDLE_UNAVAILABLE')
        perfCount('session.checkpoint.read.bytes', bundle.byteLength)
        return { checkpoint: cp, bundle }
      } catch (err) {
        // Why a checkpoint went unread, for diagnostics (its domain replays once released)
        perfCount(`session.checkpoint.unreadable:${err instanceof Error ? err.message.split(':')[0] : 'error'}`)
        this.#noteRetryAfter(err)
        if (!opened) sealed.set(domain, cp)
        return { domain, error: err instanceof Error ? err.message : String(err) }
      }
    }))
    const candidates: { checkpoint: BootCheckpoint; bundle: Uint8Array }[] = []
    for (const result of results) {
      if (result === undefined) continue
      if (result.error !== undefined) { this.checkpointNotes.set(result.domain, result.error); continue }
      // Read, so it can take the base's place: first what this device wrote behind its cut. Until
      // that is settled the base stays, and the next sync tries the same checkpoint again
      const { domain, throughMs } = result.checkpoint
      if (rebase === undefined || domain === AUTHORITY_DOMAIN || await this.session.settleOwnWrites(domain, throughMs)) candidates.push(result)
    }
    if (candidates.length > 0) await perfTimeAsync('session.checkpoint.install', () => this.#installCheckpointCandidates(candidates, rebase === undefined ? undefined : { rebase, response }))
    return sealed
  }

  /**
   * What the page asks right after it opened (`OpenLogApplicationOptions.firstQueries`), said once it is known: a live
   * view that draws from pictures says it (`createLiveView({ pictures })`). Checkpoints published from here on go by it.
   */
  setFirstQueries(questions: readonly PictureQuestion[]): void {
    this.#firstQueries = questions
  }

  /**
   * Publish a checkpoint of each domain (or of that of `name`) at its verified chain tip: its root in this device's next vote, and, once enough of
   * those who sign for the log gave the same one, the state as content on the log (encrypted under the domain's group on a private
   * domain) and with linked devices. Needs a device that signs roots for the log. Returns the checkpoints enough of them signed by now.
   */
  async publishCheckpoint(name?: string): Promise<readonly BootCheckpoint[]> {
    const out: BootCheckpoint[] = []
    const domains = name !== undefined ? [this.session.domainOf(name)] : [...this.session.domains.map(d => d.domain), AUTHORITY_DOMAIN]
    for (const d of domains) {
      const isAuthority = d === AUTHORITY_DOMAIN
      // The authority's last, and no later than the domains' own allow (`#authorityCut`)
      const bundle = await this.session.exportCheckpoint(d, isAuthority ? { throughMs: this.#authorityCut().throughMs } : { firstQueries: this.#firstQueries })
      if (bundle === null) continue
      if (bundle.gaps.length > 0) this.pictureGaps.set(d, bundle.gaps)
      else this.pictureGaps.delete(d)
      const picture = bundle.picture === null ? undefined : await this.#putCheckpointPart(d, encodePicture(bundle.picture), PICTURE_MEDIA_TYPE)
      const published = await this.session.publishCheckpoint(bundle, { ...await this.#keepBundle(d, encodeCheckpointBundle(bundle)), ...(isAuthority ? {} : checkpointPartsOf(bundle)) }, picture)
      const { throughMs, withdrawn, height } = bundle.base
      this.#noteCheckpoint(d, { throughMs, covers: bundle.count, settled: bundle.count, withdrawn, ...(height === undefined ? {} : { height }), atMs: this.#clock() })
      // Null: it waits for the votes of other signers
      if (published !== null) out.push(published)
    }
    return out
  }

  /** Keep the hints of `domain`'s checkpoint here: where they are. */
  async #keepBundle(domain: string, bytes: Uint8Array): Promise<NonNullable<LogCheckpoint['bundle']>> {
    const refs: BlobReference[] = []
    for (let at = 0; at < bytes.byteLength || at === 0; at += CHECKPOINT_PART_BYTES) refs.push(await this.#putCheckpointPart(domain, bytes.subarray(at, at + CHECKPOINT_PART_BYTES), 'application/vnd.chronolog.checkpoint+cbor'))
    return { roots: refs.map(rootOf), refs }
  }

  /** Keep a part of `domain`'s checkpoint here. Convergent under the group's key: devices that make the same checkpoint make the same content. */
  async #putCheckpointPart(domain: string, part: Uint8Array, mediaType: string): Promise<BlobReference> {
    const spec = this.session.domains.find(d => d.domain === domain), group = spec === undefined ? 'public' : domainLabel(spec)
    return (await this.#contentStore()).put(part, { mediaType, ...(group === 'public' ? { visibility: 'public' } : { visibility: 'private', group, deduplicate: true }) })
  }

  /** The newest checkpoint of `domain` a reader can start from, by its cut, as far as this device knows (-Infinity: none). */
  #checkpointCut(domain: string): number {
    const offered = this.session.lastBootResponse?.bestCheckpoints[domain]
    return Math.max(this.#lastCheckpoint(domain).throughMs, offered?.bundle !== undefined ? offered.throughMs : Number.NEGATIVE_INFINITY)
  }

  /**
   * Why a checkpoint of `domain` is owed, or null: `facts` when `publishEvery` settled past the last
   * one, `runs` when those of fewer computed enough, `votes` when only enough votes did.
   */
  #checkpointOwed(domain: string): CheckpointOwed | null {
    const tip = this.session.finality(domain)
    if (tip.finalThroughMs === null || tip.sequence?.height === 0) return null
    if (this.session.owesStart(domain)) return { by: 'facts', atOnce: false }
    const last = this.#lastCheckpoint(domain)
    // After a withdrawal at once: readers that started from a checkpoint wait for one without it
    if (this.#withdrawn(domain) > last.withdrawn) {
      return this.session.checkpointStale(domain) ? null : { by: 'facts', atOnce: true }
    }
    // And after content was hidden: a new reader goes on from one past it
    if (this.session.hiddenPast(domain, last.height, this.#checkpointCut(domain))) return { by: 'facts', atOnce: true }
    const tail = this.#settledPast(domain)
    if (tail < this.#checkpointEvery && this.session.tailFuel(domain, tail) >= CHECKPOINT_TAIL_FUEL) return { by: 'runs', atOnce: false }
    if (tail >= this.#checkpointEvery) return { by: 'facts', atOnce: tail >= CHECKPOINT_TAIL_BOUND * this.#checkpointEvery }
    if (this.#quietIn(domain) === 0) return { by: 'facts', atOnce: this.#newReader }
    const limit = domain === AUTHORITY_DOMAIN ? AUTHORITY_CHECKPOINT_VOTES : CHECKPOINT_VOTES
    const cut = domain === AUTHORITY_DOMAIN ? this.#authorityCut().throughMs : tip.finalThroughMs
    const from = Math.max(this.#checkpointCut(domain), last.triedMs)
    return this.session.votesBehindCut(domain, from, cut, limit) >= limit ? { by: 'votes', atOnce: false } : null
  }

  /** How many entries of `domain` settled past its last checkpoint, as far as this device knows. */
  #settledPast(domain: string): number {
    return this.session.finality(domain).finalCount - this.#lastCheckpoint(domain).settled
  }

  /** How long until what settled past `domain`'s last checkpoint is published, for nothing more settles in the log (`quietMs`); null when nothing did. */
  #quietIn(domain: string): number | null {
    if (this.#settledPast(domain) <= 0) return null
    if (domain === AUTHORITY_DOMAIN) {
      // Held back by a domain that has nothing to publish itself: another try gives the same one
      const cut = this.#authorityCut()
      if (cut.domain === null && cut.throughMs <= this.#checkpointCut(domain)) return null
    }
    const now = this.#clock(), count = [AUTHORITY_DOMAIN, ...this.session.domains.map(d => d.domain)].reduce((sum, d) => sum + this.session.finality(d).finalCount, 0)
    if (this.#settledSince.count !== count) this.#settledSince = { count, atMs: now }
    if (this.#newReader) return 0
    // The others only when those before them did not
    const turn = Math.min(Math.max(this.#stateSigners().indexOf(this.id), 0), CHECKPOINT_TURNS - 1)
    return Math.max(0, Math.max(this.#settledSince.atMs + this.#checkpointQuietMs, this.#checkpointCut(domain) + CHECKPOINT_RENEW_MS) + this.#checkpointQuietMs * turn - now)
  }

  /** Whether the key `id` is one of those who sign the states that others start from (the log's list `roots`). */
  #signsStates(id: string = this.id): boolean {
    const signer = this.session.authority?.latest().registers.signerLists.get('roots')?.signers[id]
    return signer !== undefined && this.#clock() < signer.until * 60_000
  }

  /** The devices that may, in the order of their turns. A keyring is no device: nobody can wait for it. */
  #stateSigners(): readonly string[] {
    return this.members().filter(m => m.keyringScope === undefined && this.#signsStates(m.principalHex)).map(m => m.principalHex).sort()
  }

  /** Somebody new will read the log: they start from what is published by then. */
  #expectReader(): void {
    if (this.#checkpointEvery === 0 || !this.#signsStates()) return
    this.#newReader = true
    if (this.#intervalMs > 0) this.#kick(0)
  }

  /** Whether another administrator's device published what settled in `domain` already. */
  async #publishedElsewhere(domain: string): Promise<boolean> {
    if (this.#stateSigners().length < 2) return false
    const latest = await this.session.host!.getLatestCheckpoint(this.logId, domain, this.session.reader(domain))
    const from = domain === AUTHORITY_DOMAIN ? this.#authorityCut().throughMs : this.session.finality(domain).finalThroughMs!
    if (latest?.bundle === undefined || latest.throughMs <= this.#checkpointCut(domain)) return false
    const first = domain === AUTHORITY_DOMAIN ? null : this.session.firstFactAfter(domain, latest.throughMs)
    if (domain === AUTHORITY_DOMAIN ? latest.throughMs < from : first !== null && first <= from) return false
    this.#noteCheckpoint(domain, { throughMs: latest.throughMs, settled: this.session.finality(domain).finalCount })
    return true
  }

  /** How many entries of `domain` were withdrawn for good: a root leaves out what is final, so none is owed before. */
  #withdrawn(domain: string): number {
    const { authority } = this.session, { finalThroughMs } = this.session.finality(AUTHORITY_DOMAIN)
    return authority === null || finalThroughMs === null || finalThroughMs < authority.startsAtMs ? 0 : factsNamedIn(authority.registersAt(finalThroughMs).withdrawn, domain).size
  }

  /**
   * The latest cut the authority's checkpoint may have: before the first write of any domain that the
   * domain's own checkpoint does not cover (`domain`, null: the authority's final cut). The
   * checkpoint says how the authority stands at its cut, not before it, so a reader that starts from
   * a later one reads the authority's history before it can judge that write.
   */
  #authorityCut(): { readonly throughMs: number; readonly domain: string | null } {
    let throughMs = this.session.finality(AUTHORITY_DOMAIN).finalThroughMs ?? Number.NEGATIVE_INFINITY, held: string | null = null
    for (const { domain } of this.session.domains) {
      const first = this.session.firstFactAfter(domain, this.#checkpointCut(domain)), { finalThroughMs, sequence } = this.session.finality(domain)
      const published = this.#checkpointCut(domain)
      // An ordered domain without a batch holds nothing back. Where nothing came after the domain's checkpoint, the authority's goes no further than it: a
      // new device judges the first by the second, and would read the authority's history for a later one
      const limit = first !== null ? first - 1 : sequence?.height === 0 || finalThroughMs === null ? Number.POSITIVE_INFINITY : published === Number.NEGATIVE_INFINITY ? finalThroughMs : published
      if (limit < throughMs) { throughMs = limit; held = first !== null || published !== Number.NEGATIVE_INFINITY ? domain : held }
    }
    return { throughMs, domain: held }
  }

  /** Whatever goes by this log's rights hears of a change as soon as it is final: enough of its signers sign that state (`LogSession.signRights`), and the others only if those don't. */
  async #signRights(): Promise<void> {
    // What it took from somebody it says early. The word of one who signs counts so by itself, where it takes more
    if (!this.#signsStates()) {
      await this.session.signEarly().catch((error: unknown) => { throwHostFault(error); perfCount('session.rights.not-signed') })
      return
    }
    const { need } = this.session.authority!.latest().registers.signerLists.get('roots')!, turn = Math.max(0, this.#stateSigners().indexOf(this.id) + 1 - need)
    const left = await this.session.signRights(Math.min(turn, MAX_RIGHTS_TURNS) * RIGHTS_TURN_MS).catch((error: unknown) => { throwHostFault(error); perfCount('session.rights.not-signed'); return null })
    if (left !== null) this.#due.in('rights', left + 1, () => { void this.#cycle() })
  }

  readonly #beside = new Map<LogApplicationSession, { readonly stop: () => void; heard: readonly unknown[] }>()

  /**
   * Go by `there` from now on while both are open here: this log goes by its authority (`source`), and hears from this device who
   * lost a right there, and that this device's person has one (docs/SHOWN.md §1). A service that holds both logs does the same
   * without anybody; so this waits a little, and says only what nobody has said. Where bindings here follow a release line in it, this
   * device puts in what is out there, if it may write (§9). Returns how to stop.
   */
  hearFrom(there: LogApplicationSession): () => void {
    this.#beside.get(there)?.stop()
    const off = there.onStatus(() => { this.#hearSoon() }), stop = (): void => { off(); this.#beside.delete(there) }
    this.#beside.set(there, { stop, heard: [] })
    this.#hearSoon()
    return stop
  }

  #hearSoon(afterMs = 0): void {
    if (this.#beside.size > 0) this.#due.in('hear', afterMs + Math.random() * HEAR_SPREAD_MS, () => {
      void this.#hearNow().catch((error: unknown) => { throwHostFault(error); perfCount('session.rights.not-heard') })
    })
  }

  /**
   * Whose time here is over because the word of the other log aged (`age`) shows their seat anew before what they wrote meanwhile goes out, or
   * that would be refused. This device does it alone, as long as it has the other log.
   */
  async #hearFirst(): Promise<void> {
    if (this.#beside.size === 0 || !this.session.owesSeat) return
    for (const there of this.#beside.keys()) if (!there.#closed) {
      await there.session.syncWithHost()
      await there.#signRights()
    }
    await this.#hearNow()
    // What was written in between is dated now, or its date would be one at which they were out
    await this.session.writeLateAgain()
  }

  async #hearNow(): Promise<void> {
    for (const [there, at] of this.#beside) {
      // Nothing is looked at twice: neither log has moved since
      const now = [there.session.rightsMark, this.session.authority?.latest().registers]
      if (this.#closed || there.#closed || !(this.can('read') || this.session.owesSeat) || now.every((v, i) => v === at.heard[i])) continue
      try {
        if (await this.session.hearFrom(there.session) > 0) { this.#hearSoon(); continue }
      } catch (error) {
        // Refused is refused until something changes; what the network lost comes with the next sync
        if (!String((error as { readonly code?: unknown }).code).startsWith('AUTHORITY_')) throw error
      }
      at.heard = now
    }
    // Last: who lost a right is never kept waiting by a release that can't be fetched
    for (const there of this.#beside.keys()) {
      await this.#hearReleases(there)
      if (!this.#closed && !there.#closed) {
        const { ackDeliveredOutbox, deliverPendingOutbox } = await import('./outbox-courier.js'), fails = (): void => { perfCount('session.outbox.failed') }
        const went = await deliverPendingOutbox(there, { to: this }).catch(fails)
        if (went !== undefined && went.delivered > 0) this.#hearSoon()
        await ackDeliveredOutbox(there, { to: this }).catch(fails)
      }
    }
  }

  /** Schedule stampede-free intra-log outbox delivery & lazy GC ack (0 work when `out` is empty). */
  #scheduleOutbox(): void {
    if (this.#closed || this.#outboxRunning) return
    const plan = hasPendingOutbox(this)
    if (!plan.ownDue && plan.otherDelayMs === null && !plan.ackDue) return
    this.#due.in('outbox', plan.ownDue ? 0 : (plan.otherDelayMs ?? 150), () => { void this.#runOutboxPass() })
  }

  async #runOutboxPass(): Promise<void> {
    if (this.#closed || this.#outboxRunning) return
    this.#outboxRunning = true
    const prevErr = this.#lastOutboxError
    let moved = false
    try {
      const plan = hasPendingOutbox(this)
      const { ackDeliveredOutbox, deliverPendingOutbox } = await import('./outbox-courier.js')
      if (plan.ownDue || plan.otherDelayMs !== null) moved = (await deliverPendingOutbox(this, { onlyOwn: plan.ownDue })).delivered > 0
      if (plan.ackDue) moved = (await ackDeliveredOutbox(this)).acked > 0 || moved
      this.#lastOutboxError = null
    } catch (err) {
      this.#lastOutboxError = err instanceof Error ? err.message : String(err)
    } finally {
      this.#outboxRunning = false
      if (this.#lastOutboxError !== prevErr) this.#emitStatus()
      // Nothing went: no signed state shows the rows yet, or it failed. The next sync looks again, or this does where none comes
      if (moved) this.#scheduleOutbox()
      else this.#due.in('outbox', OUTBOX_AGAIN_MS, () => { this.#scheduleOutbox() })
    }
  }

  /** Put in what the lines in `there` have out for bindings here. */
  async #hearReleases(there: LogApplicationSession): Promise<void> {
    const here = this.session.authority?.latest().registers
    if (this.#closed || there.#closed || here === undefined || ![...here.bindings.values()].some(b => b.follows !== undefined)) return
    const { releaseNews } = await import('./release-news.js')
    for (const { binding, seq, needs, says, shown, content } of await releaseNews(here, there)) {
      if (needs.length > 0) {
        if (this.#releasesWaiting.get(binding.topics[0]!)?.seq !== seq) { this.#releasesWaiting.set(binding.topics[0]!, { seq, needs }); this.#emitStatus() }
        continue
      }
      if (!binding.topics.every(topic => this.session.authority!.can(this.id, 'write', `topic:${topic}`, Number.MAX_SAFE_INTEGER))) continue
      // Signed a little after it was written: nothing here changes when that happens
      if (says === null || shown === null) { this.#hearSoon(RELEASE_AGAIN_MS); continue }
      await there.session.fetchContent(content)
      await this.cas.putManyVerified(await there.cas.collectSubgraph(content, { allowedPartition: 'public' }))
      if (this.session.host) await this.session.publishContent(content)
      const res = await this.session.submitAuthority([says], { shown })
      // Another device was first, or the page has changed since: looked at again with the next change
      if (!res.ok) perfCount(`session.release.refused.${res.code}`)
    }
  }

  /** Publish the checkpoints owed (`#checkpointOwed`; owner and admin devices). */
  async #checkpointIfDue(): Promise<void> {
    // A Paranoid log's readers replay: nothing to publish for them
    if (this.#checkpointEvery === 0 || !this.#signsStates() || this.#allReplay()) return
    let renewed = false
    for (const { domain } of this.session.domains) if (this.#checkpointDueNow(domain) !== null) {
      const before = this.#checkpointCut(domain)
      await this.#tryCheckpoint(domain)
      renewed ||= this.#checkpointCut(domain) > before
    }
    // The authority's too: a cold reader then starts it from its registers instead of reading it all.
    // Last, since the domains' own say how far it may reach; and with each of theirs, or a new device
    // would first ask how the authority stood at their cut
    const owed = this.#checkpointDueNow(AUTHORITY_DOMAIN)
    if (owed === null && !renewed) { this.#newReader = false; return }
    // Enough authority facts to be worth a checkpoint of each domain that holds it back
    for (const _ of owed?.by === 'facts' ? this.session.domains : []) {
      const { domain } = this.#authorityCut()
      if (domain === null || this.#lastCheckpoint(domain).triedMs >= (this.session.finality(domain).finalThroughMs ?? Number.NEGATIVE_INFINITY)) break
      await this.#tryCheckpoint(domain)
    }
    if (this.#authorityCut().throughMs > this.#checkpointCut(AUTHORITY_DOMAIN)) await this.#tryCheckpoint(AUTHORITY_DOMAIN)
    this.#newReader = false
  }

  #checkpointDueNow(domain: string): CheckpointOwed | null {
    const owed = this.#checkpointOwed(domain)
    return owed !== null && !owed.atOnce && this.#clock() - this.#lastCheckpoint(domain).atMs < this.#checkpointSpacing(owed) ? null : owed
  }

  #checkpointSpacing(owed: CheckpointOwed | null): number {
    return owed?.by === 'runs' ? Math.max(this.#checkpointMinIntervalMs, CHECKPOINT_RUNS_MS) : this.#checkpointMinIntervalMs
  }

  async #tryCheckpoint(domain: string): Promise<void> {
    const tip = this.session.finality(domain)
    if (tip.finalThroughMs === null) return
    this.#noteCheckpoint(domain, { triedMs: domain === AUTHORITY_DOMAIN ? this.#authorityCut().throughMs : tip.finalThroughMs })
    try {
      if (this.#withdrawn(domain) <= this.#lastCheckpoint(domain).withdrawn && await this.#publishedElsewhere(domain)) return
      // Nothing to publish yet: asked again after as long a quiet
      if ((await this.publishCheckpoint(domain)).length === 0) this.#settledSince = { ...this.#settledSince, atMs: this.#clock() }
      this.checkpointNotes.delete(domain)
    } catch (err) {
      // A checkpoint is an optimization for readers: a failed one never fails the sync
      this.#noteRetryAfter(err)
      this.checkpointNotes.set(domain, err instanceof Error ? err.message : String(err))
      this.#noteCheckpoint(domain, { settled: tip.finalCount })
    }
  }

  /** Take what sibling sessions over the same device store wrote (other tabs of a profile). */
  async syncFromStore(): Promise<void> {
    await this.session.syncFromStore()
  }

  // ── Live signals and presence: signed frames over links first, the service relay for the rest ──

  #signalEngine: LogSignals | null = null
  #signalEngineLoading: Promise<LogSignals> | null = null
  #signalSessionId: string | null = null
  readonly #pendingSignalJoins = new Map<string, number>()
  #pendingPresenceStart = false
  #pendingPresenceState: unknown = null
  readonly #pendingPresenceListeners = new Map<(entries: readonly LogPresenceEntry[]) => void, { stop?: () => void }>()
  #signalLoopRunning = false
  #signalWatchStop: AbortController | null = null

  get #signalSession(): string {
    return this.#signalSessionId ??= bytesToHex(crypto.getRandomValues(new Uint8Array(16)))
  }

  /** Load and initialize the signal and presence engine (`log-signals.ts`) on first use. */
  #loadSignals(): Promise<LogSignals> {
    if (this.#signalEngine !== null) return Promise.resolve(this.#signalEngine)
    if (this.#signalEngineLoading !== null) return this.#signalEngineLoading
    const app = this
    const now = this.#openOptions.now ?? Date.now
    const session = this.#signalSession
    const loading = import(/*! @chronolog-lazy */ './log-signals.js').then(({ LogSignals: Signals }) => {
      if (this.#signalEngine !== null) return this.#signalEngine
      const engine = new Signals({
        logId: this.logId,
        id: this.id,
        signingSeed: this.identity.signingSeed,
        lifetime: this.signal,
        now,
        mayUseSignals: author => app.#mayUseSignals(author),
        keyOf: app.session.keyOf,
        // Whoever relays signals answers, whatever else of the service is out: a new device finds the others by it
        missesKey: id => { void app.session.wantKeys([id], true) },
        passKey: key => { app.session.keys.pass(key) },
        isReader: device => app.canPeerLink(device),
        seal: (topic, text, group) => app.#sealSignal(topic, text, group),
        open: (topic, body) => app.#openSignal(topic, body),
        relay: (frame, to) => app.#relayFrame(frame, to),
        wakeRelay: () => app.#startSignalLoop(),
        claimsAsked: (by, payload) => {
          const ask = readClaimAsk(payload)
          if (ask !== null) app.session.claimsAsked(by, ask)
        },
        drafted: (by, payload, group) => { app.#draftsOpen.then(drafts => { drafts.receive(by, payload, group) }, () => undefined) },
        affinityTopics: () => app.session.interests.joined(),
      }, {
        session,
        ...(this.#openOptions.presence?.ttlMs !== undefined ? { presenceTtlMs: this.#openOptions.presence.ttlMs } : {}),
        ...(this.#openOptions.presence?.siblings !== undefined ? { siblings: this.#openOptions.presence.siblings } : {}),
      })
      this.#signalEngine = engine
      this.session.onKeys(() => engine.authorityChanged())
      let there = new Set<string>()
      engine.presence.onChange(entries => {
        this.session.claimPeersChanged()
        const nowOnline = new Set(entries.filter(e => e.online).map(e => e.device)), came = [...nowOnline].some(device => !there.has(device))
        there = nowOnline
        if (came) this.#drafts?.then(drafts => { drafts.showAgain() }, () => undefined)
      })
      if (this.#paused) engine.setPaused(true)
      for (const [listener, entry] of this.#pendingPresenceListeners) {
        entry.stop = engine.presence.onChange(listener)
      }
      this.#pendingPresenceListeners.clear()
      for (const [topic, count] of this.#pendingSignalJoins) {
        for (let i = 0; i < count; i++) engine.join(topic)
      }
      this.#pendingSignalJoins.clear()
      if (this.#pendingPresenceStart) {
        this.#pendingPresenceStart = false
        engine.presence.start()
      }
      return engine
    })
    loading.catch(() => { if (this.#signalEngineLoading === loading) this.#signalEngineLoading = null })
    return this.#signalEngineLoading = loading
  }

  #relayChain: Promise<void> = Promise.resolve()

  /** Votes by tag over the service (tag-mail.ts), for those whom no link leads to. Only who votes with many others loads what they need. */
  readonly #tagRelay: TagRelay & { take(payload: unknown): Promise<void> } = {
    online: () => {
      const engine = this.#signalEngine
      if (engine === null) {
        this.#pendingPresenceStart = true
        void this.#loadSignals().catch(() => undefined)
        return new Set()
      }
      const { presence } = engine
      // Whoever votes so has to be seen, and to listen
      if (!presence.active) presence.start()
      return this.#pushed ? new Set(presence.online().map(e => e.device)) : new Set()
    },
    send: mail => { void this.#tagMailer().then(mailer => { mailer.send(mail) }).catch(() => undefined) },
    take: async payload => {
      const { tags } = this.session
      if (tags !== null) await tags.receiveMail(this.#tagRelay, (await import('./tag-mail.js')).openTagMail((payload as { m?: unknown } | null)?.m))
    },
  }
  #mailer: Promise<TagMailer> | null = null
  #tagMailer(): Promise<TagMailer> {
    return this.#mailer ??= import('./tag-mail.js').then(({ TagMailer }) => new TagMailer({
      logId: this.logId, identity: this.identity, now: this.#openOptions.now ?? Date.now,
      relay: async (frame, to) => { if (!this.#paused) await this.#relayFrame(frame, to) },
    }))
  }
  /** One at a time, in order, on the signal stream. The relay may have nothing by this device yet: with the key beside the frame it can check it. */
  async #relayFrame(frame: Uint8Array, to: PrincipalId | null, withKey = false): Promise<void> {
    const sent = this.#relayChain.then(() => this.session.relaySignalFrame(frame, to, withKey))
    this.#relayChain = sent.then(() => undefined, () => undefined)
    try { await sent } catch (error) {
      if (withKey || !String((error as Error)?.message).includes('SIGNAL_AUTHOR_UNKNOWN')) throw error
      await this.#relayFrame(frame, to, true)
    }
  }

  /**
   * Who may send signals here, as the relay admits them, judged by the latest authority: a reader;
   * on a log whose signal domain is public and a guest key or account not banned, anyone where
   * anyone may write, or a signed-in guest within the window of the sign-in its guest facts folded
   * here carried (`guestMaySignal`). Frames and presence from anyone else are dropped. This device
   * too, when it writes as a guest.
   */
  #mayUseSignals(author: string): boolean {
    if (this.can('read', { who: author })) return true
    // This device before it read the log's authority from anywhere (a cold device the service does
    // not answer): it cannot know its own admission yet, so it announces itself; every receiver (and
    // the relay) judges its frames by its own authority, so a link that brings the authority starts
    if (author === this.id && !this.#serviceAnswered && (this.session.authority?.size ?? 0) === 0) return true
    if (domainLabel(domainRecordOf(this.genesis, ROOT_TOPIC)) !== 'public') return false
    const regs = this.session.authority?.latest().registers
    if (regs === undefined) return false
    return guestMaySignal(regs, author, this.session.signedInGuest(author), (this.#openOptions.now ?? Date.now)())
  }

  /** The group a private log's signals are sealed under (those of the root), or null when public. */
  #signalGroup(): string | null {
    const label = domainLabel(domainRecordOf(this.genesis, ROOT_TOPIC)!)
    return label === 'public' ? null : label
  }

  #signalAad(topic: string): Uint8Array {
    return utf8(`chronolog/signal/v1:${this.logId}:${topic}`)
  }

  async #sealSignal(topic: string, text: string, group = this.#signalGroup()): Promise<LogSignalBody> {
    if (group === null) return { kind: 'clear', text }
    const held = this.session.getGroupKey(group)
    if (held === null) throw Object.assign(new Error('SIGNAL_KEY_MISSING'), { code: 'SIGNAL_KEY_MISSING' })
    const sealed = await encryptEpochPayload(held.key, utf8(text), this.#signalAad(topic))
    return { kind: 'sealed', group, epoch: held.epoch, nonce: sealed.nonce, ciphertext: sealed.ciphertext }
  }

  async #openSignal(topic: string, body: LogSignalBody): Promise<string | null> {
    // A draft is sealed for its domain's readers. Whether it was, `LogDrafts.receive` looks at
    const group = topic === LOG_DRAFTS_TOPIC ? body.kind === 'sealed' ? body.group : null : this.#signalGroup()
    if (group === null) return body.kind === 'clear' ? body.text : null
    if (body.kind !== 'sealed' || body.group !== group) return null
    const held = this.session.getGroupKey(group, body.epoch)
    if (held === null) return null
    try {
      const plain = await decryptEpochPayload(held.key, body, this.#signalAad(topic))
      return decodeUtf8(plain)
    } catch {
      return null
    }
  }

  /** Whether the service last answered that it speaks another protocol. A slow sync asks again, and streams open once one goes through. */
  #serviceDiffers(): boolean {
    return this.#syncError?.startsWith('PROTOCOL_MISMATCH') === true
  }

  /** Whether the relay loop has something to deliver to (signals, presence or change notices) over a connection that carries signals. */
  #relayWanted(): boolean {
    return !this.#paused && !this.#hostGone && !this.#serviceDiffers() && this.session.canWatchSignals && ((this.#signalEngine?.listening ?? false) || this.#changeWatch)
  }

  /**
   * The service pushes this session notices of new facts (`$log`) over its open signal stream:
   * syncs follow them instead of a timer. Set while the stream is connected.
   */
  #pushed = false
  /** Whether this session keeps a pushed stream open for change notices (its host offers one). */
  #changeWatch = false

  #startSignalLoop(): void {
    if (this.#signalLoopRunning || this.#closed) return
    this.#signalLoopRunning = true
    void this.#runSignalLoop()
  }

  #setPushed(pushed: boolean): void {
    if (this.#pushed === pushed) return
    this.#pushed = pushed
    if (!this.#closed) this.#emitStatus()
    // Connected: catch up on what settled before the stream opened. Dropped: resume the timer.
    if (pushed) { this.session.mayLack(); this.#kick(0) }
    else if (this.#intervalMs > 0 && this.#syncing === null && !this.#due.has('sync')) this.#kick(this.#fallbackDelay())
  }

  /** What the notices heard since then name (`null`: one could not name them all). */
  #changeNamed: [string | null, string][] | null = []
  /** The domains they are about (`null`: one didn't say). */
  #changeAbout: Set<string> | null = new Set()
  /** A notice since the grace began said the service stored votes, and how many this session held then. */
  #changeVotes: number | null = null
  /** When the last (or next planned) change sync of a member with links is due (opening syncs). */
  #changeSyncAt = Date.now()

  /**
   * The log's change notice: sync, unless links already carried the change (`CHANGE_*`).
   */
  #heardChange(notice: unknown): void {
    if (isRecordLike(notice) && notice.voters === true) {
      if (this.session.votersCame()) this.#moved()
      // It may say nothing else
      if (noticeTags(notice)?.length === 0 && notice.votes !== true && notice.lockboxes === undefined) return
    }
    const named = noticeTags(notice), about = noticeDomains(notice)
    if (isRecordLike(notice) && Array.isArray(notice.asked)) for (const one of notice.asked as unknown[]) {
      if (Array.isArray(one) && typeof one[0] === 'string' && Number.isSafeInteger(one[1])) this.session.heardAsk(one[0], one[1] as number, null)
    }
    if (isRecordLike(notice) && noticeTagList(notice.lockboxes)) {
      if (this.#stored.size > KEYS_STORED_MAX) this.#stored.clear()
      for (const tag of notice.lockboxes) this.#stored.add(tag)
    }
    if ((this.#mesh?.list().length ?? 0) === 0) { this.#heardUnlinked(notice, named, about); return }
    // Lockboxes are on the service alone: a member that lacks a key fetches them now
    if (this.#bringsKeys(notice)) { this.session.mayLack(about ?? undefined); this.#moved(); return }
    // Fast path: if links (or publicBatch) already delivered every named entry and no votes are
    // flagged, skip the 400 ms grace timer completely.
    if (!this.#due.has('change') && named !== null && named.length > 0 && !(isRecordLike(notice) && notice.votes === true) && named.every(([, tag]) => this.session.holdsTag(tag))) {
      this.#movedLater()
      return
    }
    if (about === null) this.#changeAbout = null
    else for (const domain of about) this.#changeAbout?.add(domain)
    if (named === null || this.#changeNamed === null || this.#changeNamed.length + named.length > CHANGE_NAMED_MAX) this.#changeNamed = null
    else this.#changeNamed.push(...named)
    if (isRecordLike(notice) && notice.votes === true && this.#changeVotes === null) this.#changeVotes = this.session.votesTaken
    if (this.#due.has('change')) return
    this.#due.in('change', this.session.signsFinality ? CHANGE_VOTER_GRACE_MS : CHANGE_LINK_GRACE_MS, () => {
      const entries = this.#changeNamed, domains = this.#changeAbout ?? undefined
      this.#changeNamed = []
      this.#changeAbout = new Set()
      const votesBefore = this.#changeVotes
      this.#changeVotes = null
      if (this.#closed) return
      // The service stored votes and no link brought one since: links carry only votes a
      // member pulled, so with every linked member waiting none would come (finality would stall)
      const lacks = entries === null ? null : entries.filter(([, tag]) => !this.session.holdsTag(tag)), votes = votesBefore !== null && this.session.votesTaken === votesBefore
      if (votes || lacks?.length !== 0) this.session.mayLack(domains)
      // Anything named that no link brought (or a notice that could not say) is fetched now
      // (a domain this member cannot read is not fetched by a sync either)
      if (votes || (lacks?.some(([domain]) => domain === null || this.#takes(domain)) ?? true)) { this.#wrote(); return }
      this.#movedLater()
    })
  }

  /** Whether the service stored a lockbox this device may wait for, for a group's key or its person's secrets (or more than its notice names). */
  #bringsKeys(notice: unknown): boolean {
    if (!isRecordLike(notice) || notice.lockboxes === undefined) return false
    const { lockboxes } = notice
    this.#sharedKeys = null
    this.session.boxesCame()
    return this.session.seatSecrets.waits || this.#missingKeys().some(k => !noticeTagList(lockboxes) || lockboxes.includes(lockboxTag(this.logId, { ...k, recipientHex: this.id })))
  }

  /** Whether this device owes the log a checkpoint, which nobody waits for. */
  #owesLater(): boolean {
    return this.#checkpointEvery > 0 && this.#signsStates() && !this.#allReplay() &&
      [AUTHORITY_DOMAIN, ...this.session.domains.map(d => d.domain)].some(d => this.#checkpointDueNow(d) !== null)
  }

  /** Sync for what can wait, at most every `CHANGE_SYNC_LINKED_MS`. */
  #movedLater(): void {
    const now = Date.now()
    if (this.#changeSyncAt <= now) this.#changeSyncAt = Math.max(now, this.#changeSyncAt + CHANGE_SYNC_LINKED_MS)
    this.#kick(this.#changeSyncAt - now)
  }

  /**
   * A change notice to a member no link reaches: it syncs at once,
   * unless the notice names only entries this member holds. Its own writes come back that way: the
   * submit's acknowledgement and the authority pull after it bring them in, so a sync would pull
   * nothing. A notice that names its entries in part (`null`), flags certificates (`votes`), or flags lockboxes
   * while this member lacks a key still syncs at once; one that names an entry this member does
   * not hold once its own submissions under way have ended syncs then.
   */
  #heardUnlinked(notice: unknown, named: readonly (readonly [string | null, string])[] | null, about: readonly string[] | null): void {
    const flagged = isRecordLike(notice) && (notice.votes === true || this.#bringsKeys(notice))
    if (flagged || named === null) { this.session.mayLack(about ?? undefined); this.#wrote(); return }
    const lacking = (): boolean => {
      const lacks = named.filter(([, tag]) => !this.session.holdsTag(tag))
      if (lacks.length > 0) this.session.mayLack(about ?? undefined)
      return lacks.some(([domain]) => domain === null || this.#takes(domain))
    }
    void Promise.all([this.#syncing, this.session.ownWritesSettled()]).catch(() => undefined).then(() => {
      if (this.#closed) return
      if (lacking()) { this.#wrote(); return }
      // What a sync would show of its own writes shows now: an authority they advanced (who may
      // signal, whom to link) and the status
      this.#emitStatus()
      // Something else on this device pulled the entries: what only this session's sync does still has to come
      if (this.#owesLater()) this.#movedLater()
    })
  }

  /** The wait before the next signal stream after `failures` failed or dropped ones in a row (`SIGNAL_STREAM_RETRY_*`). */
  static signalStreamRetryMs(failures: number, random = Math.random): number {
    const wait = failures <= SIGNAL_STREAM_PATIENT
      ? Math.min(SIGNAL_STREAM_RETRY_MAX_MS, SIGNAL_STREAM_RETRY_MS * 2 ** Math.min(failures, 16))
      : Math.min(SIGNAL_STREAM_BLOCKED_MS, SIGNAL_STREAM_RETRY_MAX_MS * 2 ** Math.min(failures - SIGNAL_STREAM_PATIENT, 16))
    return wait * (1 + random() / 4)
  }

  /** Ends the wait before the next stream, while the loop waits: the tab was shown. */
  #signalRetryNow: (() => void) | null = null

  /** A grant can wake a denied listener early. Keep a timer: the host can lift a suspension without an authority fact. */
  async #waitForSignalRetry(delayMs: number, deniedAt?: number): Promise<void> {
    if (this.#closed || !this.#relayWanted()) return
    const stop = new AbortController()
    this.#signalWatchStop = stop
    await new Promise<void>(resolve => {
      const done = () => {
        this.#signalRetryNow = null
        clearTimeout(timer)
        unsubscribe?.()
        resolve()
      }
      const timer = setTimeout(done, delayMs)
      this.#signalRetryNow = done
      const check = () => {
        if ((this.session.authority?.size ?? 0) !== deniedAt) done()
      }
      const unsubscribe = deniedAt === undefined ? null : this.onStatus(check)
      stop.signal.addEventListener('abort', done, { once: true })
      if (unsubscribe !== null) check() // Authority may have advanced during the failed request.
    })
    this.#signalWatchStop = null
  }

  async #runSignalLoop(): Promise<void> {
    let ring: string | null = null
    let after = 0
    // Streams that failed or dropped in a row (the next one waits `signalStreamRetryMs`), and
    // refusals in a row (a listener the relay refused waits longer, or for an authority change)
    let streamFailures = 0
    let refusals = 0
    /** Whether a stream of this loop opened yet. */
    let reached = false
    let delivering: Promise<void> = Promise.resolve()
    const deliver = (signals: readonly RelayedSignal[]) => {
      delivering = delivering.then(async () => {
        for (const relayed of signals) try {
          // The service's notice that the log settled new facts (no participant can send a `$` topic)
          if (relayed.topic === LOG_CHANGED_SIGNAL) {
            const batch = relayed.publicBatch
            // Use the ordinary verified peer ingestion path. A lost, damaged or
            // incomplete hint leaves missing tags and triggers normal catch-up.
            if (batch && !this.#closed && !this.#paused && this.session.online && !this.#needsBoot &&
              batch.domain !== AUTHORITY_DOMAIN &&
              Array.isArray(batch.entries) && batch.entries.length > 0 && batch.entries.length <= NOTICE_MAX_ENTRIES) {
              const entries: readonly GivenEntry[] = batch.entries
              try {
                await this.session.ingestPeerEntries(batch.domain, entries.map(e => e.entry), { keys: entries.flatMap(e => e.keys), ...(batch.results === undefined ? {} : { results: batch.results }) })
              } catch { this.#moved() }
            }
            this.#heardChange(relayed.payload)
            continue
          }
          if (relayed.topic === ENTRY_OFFER_SIGNAL) {
            if (!this.#closed && !this.#paused) await this.session.ingestOffer(relayed.payload as EntryOffer).catch(() => undefined)
            continue
          }
          if (relayed.topic === LOG_VOTES_TOPIC) {
            // Nobody waits for it, and what isn't right in it is dropped
            void this.#tagRelay.take(relayed.payload).catch(() => undefined)
            continue
          }
          // A signed frame: verified whoever relayed it (`relayed.from` is not trusted)
          await this.#signalEngine?.receiveRelayed(relayed.payload)
        } catch (error) {
          throwHostFault(error)
          // One that can't be taken doesn't end the hearing of those after it
          this.session.mayLack()
          if (!this.#closed) this.#moved()
        }
      })
    }
    while (!this.#closed && this.#relayWanted()) {
      if (this.#retryAt > Date.now()) {
        await this.#waitForSignalRetry(Math.min(2_147_483_647, this.#retryAt - Date.now()))
        continue
      }
      const authorityCount = this.session.authority?.size ?? 0
      const requestedAt = Date.now()
      // Pushed by the service until the stream ends; then another, from the cursor
      const stop = new AbortController()
      this.#signalWatchStop = stop
      let refused = false
      let openedAt = 0
      try {
        await this.session.watchSignals({ ring, after }, batch => {
          // Ended on this side: what still arrives comes again from the cursor
          if (stop.signal.aborted) return
          if (openedAt === 0) {
            openedAt = Date.now()
            void this.session.takeOffers(true).catch(() => undefined)
            if (this.session.votersCame()) this.#moved()
          }
          ring = batch.ring
          after = batch.cursor
          this.#heardAt = Date.now()
          // The first batch answers the stream's signed request: it is open. Back after a drop,
          // this device announces itself again (the others may have let its presence lapse)
          if (!this.#pushed && reached) this.#signalEngine?.presence.announce()
          reached = true
          refusals = 0
          this.#setPushed(true)
          deliver(batch.signals)
        }, stop.signal)
      } catch (err) {
        if (/^LOG_GONE\b/u.test((err as Error | null)?.message ?? '')) this.#failed(err)
        else this.#noteRetryAfter(err, requestedAt)
        refused = (err as Error | null)?.message === 'SIGNAL_UNAUTHORIZED'
        if ((err as { readonly code?: unknown } | null)?.code === 'PROTOCOL_MISMATCH') { this.#syncError = (err as Error).message; this.#emitStatus() }
      } finally {
        this.#signalWatchStop = null
        this.#setPushed(false)
      }
      if (this.#closed) break
      // Only a stream that lived counts as healthy: one closed right after it opened backs off like a failure
      if (openedAt !== 0 && Date.now() - openedAt >= SIGNAL_STREAM_STABLE_MS) streamFailures = 0
      // Refused: later, or when the authority changes. Ended, dropped or never opened (offline, a
      // proxy refusing upgrades): soon again, never a slower path
      if (refused) await this.#waitForSignalRetry(Math.min(60_000, 10_000 * 2 ** Math.min(refusals++, 5)), authorityCount)
      // (A hidden tab that hears nothing syncs every five minutes, and tries a stream no more often)
      else await this.#waitForSignalRetry(streamFailures > SIGNAL_STREAM_PATIENT && this.#visibilityDocument?.visibilityState === 'hidden'
        ? 300_000 : LogApplicationSession.signalStreamRetryMs(streamFailures++))
    }
    await delivering
    this.#signalLoopRunning = false
  }

  /**
   * Live signals: ephemeral messages between readers, each a frame signed by the sending device
   * (`log-signal-frame.ts`) and verified on receipt whatever path it took. On a private log the
   * payload is sealed under its key group. Topics are groups: subscribing to a topic (or `join`)
   * joins it, and a frame goes only to the members that joined its topic, over links among them
   * first and the service relay for members no link reaches. On a public log guests may listen,
   * and may send when anyone can write as a guest. Never stored.
   */
  #signalsApi: LogSignalsApi | null = null
  #presenceApi: LogPresenceApi | null = null

  get signals(): LogSignalsApi {
    if (this.#signalsApi !== null) return this.#signalsApi
    const app = this
    return this.#signalsApi = {
      available: true,
      get delivery() { return app.#peersOptions === null ? 'relay' : 'peers' },
      get session() { return app.#signalEngine?.session ?? app.#signalSession },
      get canSend() { return app.#signalEngine?.canSend ?? app.#mayUseSignals(app.id) },
      send: async (topic, payload, options = {}) => (await app.#loadSignals()).send(topic, payload, options),
      subscribe: (options = {}) => {
        const loading = app.#loadSignals()
        void loading.catch(() => undefined)
        return {
          async *[Symbol.asyncIterator]() {
            const engine = await loading
            yield* engine.subscribe(options)
          },
        }
      },
      join: topic => {
        let left = false
        if (app.#signalEngine !== null) {
          const leave = app.#signalEngine.join(topic)
          app.#signalEngine.presence.start()
          return leave
        }
        app.#pendingSignalJoins.set(topic, (app.#pendingSignalJoins.get(topic) ?? 0) + 1)
        app.#pendingPresenceStart = true
        void app.#loadSignals().catch(() => undefined)
        return () => {
          if (left) return
          left = true
          if (app.#signalEngine !== null) { app.#signalEngine.leave(topic); return }
          const n = app.#pendingSignalJoins.get(topic) ?? 0
          if (n <= 1) app.#pendingSignalJoins.delete(topic)
          else app.#pendingSignalJoins.set(topic, n - 1)
        }
      },
      leave: topic => {
        if (app.#signalEngine !== null) { app.#signalEngine.leave(topic); return }
        const n = app.#pendingSignalJoins.get(topic) ?? 0
        if (n <= 1) app.#pendingSignalJoins.delete(topic)
        else app.#pendingSignalJoins.set(topic, n - 1)
      },
      joined: () => app.#signalEngine !== null ? app.#signalEngine.joined() : [...app.#pendingSignalJoins.keys()].sort(),
      diagnostics: () => app.#signalEngine?.diagnostics() ?? {
        sent: 0, signed: 0, linkOnly: 0, ticks: 0, delivered: 0, rendezvous: 0, viaPeer: 0, viaRelay: 0, viaTab: 0, forwarded: 0, relayed: 0,
        dropped: { invalid: 0, forged: 0, duplicate: 0, expired: 0, unauthorized: 0, unknownAuthor: 0, unknownChain: 0, undecryptable: 0, notJoined: 0, notForMe: 0, late: 0 },
      },
    }
  }

  /**
   * One presence for the log: each member's signed state (online, an optional user-defined JSON
   * value of at most 1 KiB, the topics it joined, its links) with a TTL, latest value per device.
   * Publishing starts with `set`, a `join`, a subscription or the peer mesh, and is refreshed before
   * the TTL runs out; a newly linked neighbour receives the current set when the link opens.
   */
  get presence(): LogPresenceApi {
    if (this.#presenceApi !== null) return this.#presenceApi
    const app = this
    return this.#presenceApi = {
      set: async state => {
        app.#pendingPresenceState = state
        await (await app.#loadSignals()).presence.set(state)
      },
      get state() { return app.#signalEngine !== null ? app.#signalEngine.presence.state : app.#pendingPresenceState },
      start: () => {
        if (app.#signalEngine !== null) { app.#signalEngine.presence.start(); return }
        app.#pendingPresenceStart = true
        void app.#loadSignals().catch(() => undefined)
      },
      list: () => app.#signalEngine?.presence.entries() ?? [],
      online: () => app.#signalEngine?.presence.online() ?? [],
      get: device => app.#signalEngine?.presence.get(principalOf(device)),
      members: () => app.#signalEngine?.presence.members() ?? [],
      onChange: listener => {
        if (app.#signalEngine !== null) return app.#signalEngine.presence.onChange(listener)
        const entry: { stop?: () => void } = {}
        app.#pendingPresenceListeners.set(listener, entry)
        void app.#loadSignals().catch(() => undefined)
        return () => {
          app.#pendingPresenceListeners.delete(listener)
          entry.stop?.()
        }
      },
      get ttlMs() { return app.#signalEngine?.presence.ttlMs ?? app.#openOptions.presence?.ttlMs ?? DEFAULT_PRESENCE_TTL_MS },
    }
  }

  /**
   * One bounded delivery pass of the log's final releases to `sink` (`deliverLogEffects`), with
   * delivery records and the sink's cursor in this session's store: run it after syncs, and again
   * after a crash, to resume.
   */
  async deliverEffects(options: {
    readonly sink: EffectSink
    readonly topic?: string
    readonly signal?: AbortSignal
    readonly maxEffects?: number
    readonly dispatchTimeoutMs?: number
    readonly now?: () => number
  }): Promise<LogEffectDeliveryPass> {
    return (await import('./effect-delivery.js')).deliverLogEffects(this, this.#store, options)
  }

  /**
   * Open a live branch over this log's real fold engine — local (in-memory, zero host RTT) or
   * shared (a child log participants join via `joinBranch`). Runs the log's real bindings,
   * derivations (`chronolog:derive`), `applyFrom`, and claim policy; nothing touches the parent
   * log until `branch.publish()` promotes entries back.
   */
  async branch(options: LogBranchOptions = {}): Promise<LogBranch> {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    return (await import('./local-branch.js')).branchOf(this, options, {
      store: this.#store, opened: this.#localBranches, closed: () => this.#closed,
      shared: async (domain, at) => (await sharedBranches()).openSharedBranch(this.#sharedBranchParent(), domain, at),
      checkExpectations: (domain, expects) => this.#checkExpectations(domain, expects),
      // Nothing on a branch is final
      view: ({ snapshot, cas, query, needOf }, last) => this.#placeView(snapshot, {
        digest: `${this.logId.slice(0, 16)}:${snapshot.stateRoot.slice(0, 16)}:branch:${last}`, stateRoot: snapshot.stateRoot, evidence: readEvidenceDigest([]),
      }, { cas, query, needOf, finalThroughMs: () => null }),
    })
  }

  /** List locally persisted private branches stored in this device's `BytesStore` for this log. */
  async listPersistedBranches(): Promise<readonly PersistedBranchSummary[]> {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    return (await import('./branch-journal.js')).BranchJournal.list(this.#store, this.logId)
  }

  /** Join an existing shared branch created by `app.branch({ shared: true })`. */
  async joinBranch(genesis: DomainLogGenesis, options: { readonly topic?: string } = {}): Promise<LogBranch> {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    const domain = domainsOf(genesis).of(options.topic ?? ROOT_TOPIC)
    return (await sharedBranches()).joinSharedBranch(this.#sharedBranchParent(), domain, genesis)
  }

  #sharedBranchParent(): SharedBranchParent {
    const options = this.#openOptions
    return {
      app: this, closed: () => this.#closed,
      open: genesis => LogApplicationSession.open({ ...options, genesis, store: new MemoryBytesStore(), cas: this.cas, builtins: this.builtins, syncIntervalMs: options.syncIntervalMs ?? 0 }),
    }
  }

  async close(): Promise<void> {
    if (this.#closed) return
    // What is still open is a write like any other. One that can't be made so soon stays in the store for the next session
    const drafts = this.#drafts?.then(all => all.endAll()).catch(() => undefined)
    if (drafts !== undefined) {
      let waited: ReturnType<typeof setTimeout> | undefined
      await Promise.race([drafts, new Promise(resolve => { waited = setTimeout(resolve, CLOSE_WAIT_MS) })])
      clearTimeout(waited)
      if (this.#closed) return
    }
    this.#closed = true
    this.#visibilityDocument?.removeEventListener('visibilitychange', this.#visibilityChanged)
    this.#hints?.close()
    await this.session.showVotes().catch(() => undefined)
    // A host gets what is on its way to it. For one that says nothing a closing page doesn't wait: what it lacks is kept and sent next time
    const patience = setTimeout(() => this.session.leaveHost(), CLOSE_WAIT_MS)
    // The last one there claims now, not once the time for that has come. Who is there it knows only until it leaves
    await this.session.publishAttestations({ leaving: true }).catch(() => 0)
    // Tell the others this device left (bounded: a closing page does not wait on the network)
    const leaving = this.#signalEngine?.presence.leave()
    if (leaving !== undefined) await Promise.race([leaving, new Promise(resolve => setTimeout(resolve, 500))])
    await this.#mesh?.close()
    this.#lifetime.abort(new Error('SESSION_CLOSED'))
    await Promise.all([...this.#localBranches].map(branch => branch.close()))
    this.#signalWatchStop?.abort()
    this.#detachAsk?.()
    this.#detachSequence?.()
    this.#due.end()
    this.#sqlJoinCache?.close()
    for (const { stop } of [...this.#beside.values()]) stop()
    while (this.#syncing !== null) await this.#syncing.catch(() => undefined)
    if (this.session.pendingCount > 0 && this.session.online && !this.#needsBoot && this.#retryAt <= Date.now()) await this.session.publishPending().catch(() => undefined)
    clearTimeout(patience)
    await this.#checkpointRun
    this.#unsubscribe()
    await this.#own.settled()
    for (const w of [...this.#settleWaiters.keys()]) w()
    for (const w of [...this.#foldWaiters.keys()]) w()
    // The log session ends with the page: its writes made durable, its foreign subscriptions ended
    // at their services, and every later call on it refused (`LogSession.close`)
    await this.session.close()
    this.#contentClosed = true
    await (await this.#contentMaking?.catch(() => null))?.close()
    this.#sandbox.dispose()
    await this.#ownedReducerHost?.close()
    this.#emitStatus()
  }
}

/** Somebody as the authority names them: a key or its id, in hex, becomes `pid:<id>`. */
function subjectOf(subject: string): string {
  return /^(?:[0-9a-f]{2}){32,}$/u.test(subject) ? deviceSubjectOf(subject) : subject
}
