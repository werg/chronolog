import { assertGenesisRecords, domainLabel } from './domain-records.js'
import { evaluateLogAuthority, isWellFormedObservationCut, logTimeKey, type CheckedEntry, checkedEntry, verifyExportedViewCutQuorum, type ExportedViewCut, type QuorumState } from './log-entries.js'
import { deriveInitialQuorumFromGenesis } from './release-track.js'
import { DEFAULT_SETTLEMENT, resolveSettlement, type ResolvedSettlement } from './log-anchors.js'
import { keysBeside, type KeyOf, MAX_KEYS_ASKED, type WholeKey } from './log-keys.js'
import { KEY_SCHEME, assertKnownOptions, bytesToHex, compareBytes, hexToBytes, optionKeys, perfCount, perfMax, sha256Sync, throwHostFault, utf8, isPrincipalId, principalOf, type PrincipalId, sameStep, NO_STEP, type StepName } from '@chronolog/canonical'
import { LOG_PRESENCE_TOPIC, logSignalDomain } from './log-signals.js'
import type { ReferenceResult } from '@chronolog/datalog'
import { bringsSource, decodeAnyEntry, decodeEntry, flowRulePermitsRead, readEntry, voteParts, writingOf, type EntryHead, type EntryPart, type FactLabel, type LogEntry, type NegentropyMessage, type ShownCheck } from '@chronolog/kernel'
import { claimsIn } from '@chronolog/derivations'
import { buildProllyTree, diffProllyTreeHashes, mutateProllyTree, proveProllyLookup, proveProllyRange, rangeProllyEntries, type ProllyKeyMode, type ProveProllyRangeQuery } from '@chronolog/prolly'
import {
  ContentAddressedStore,
  MemoryBytesStore,
  contentResourceHashes,
  decodeCasNode,
  plainCasTransferBody,
  parseCasRef,
  readBlobDag,
  readBytesMany,
  type BytesStore,
  type BytesStoreEntry,
  type TransferOutcome,
} from '@chronolog/records'
import { decodeStateNode } from '@chronolog/materializer/state-node'
import { guestQuotaExcluded, guestQuotaItem, guestQuotaLookBackMs, guestQuotaNewKey, guestQuotaWindow, type GuestQuotaItem } from './log-guest-quota.js'
import { workerOf, worksForPersonOf } from './authority-members.js'
import { createAuthorityEntry, domainFactKey, factsNamedIn, historyRetentionOf, isBannedSigner, applyAuthorityEntry, epochReaderExpired, prepareAuthorityHooks, AUTHORITY_DOMAIN, AuthorityRegisters, assertionOf, evaluateAuthority, authorityStateOf, capable, deviceSubjectOf, opensGuestWrites, opensWrites, signsAs, signJoinAttestation, canonicalOrgGroups, validOrgGroups, MAX_ATTESTED_GROUPS, type JoinAttestation, verifyHostRequestSignature, guestStanding, guestContentStanding, isJoined, guestLimitsOf, canDecideDerivation, credentialOf, type HostRequestAction, type SignedHostRequest, laterSignedInGuest, guestMaySignal, signedInGuestOf, type SignedInGuest, mayRemove, viewSigners, type KeyLimit, mayRestore } from './datalog-authority.js'
import { registerRowAt, registerRowChanges, registerRowPath, registersFromRows } from './authority-index.js'
import { resourceTarget } from './log-authority-view.js'
import { accountSubject, can as canOn, fromOf, PAGE, holdsWithin } from '@chronolog/authority'
import { readStatement } from './authority-relations.js'
import { contentOf } from './log-programs.js'
import { commandTopics } from './log-session-derivations.js'
import { GENESIS_POSITION } from './domain-records.js'
import { entryHolds, entryRow, outerEntry, signerKeys, signersOf as entrySigners, votedOn, votesDomain, votesRecord, type OuterEntry, signersIn } from './entry-log.js'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { hkdfSha256 } from '@chronolog/crypto'
import { voteOf, type Vote } from './vote-book.js'
import { shownCheck } from './shown-check.js'
import { logOf } from './authority-sources.js'
import { AuthorityRoots } from './authority-roots.js'
import { newsBetween, type SignedAuthority } from './seats-between-logs.js'
import type { ShowRowsAccess } from './show-rows.js'
import { keysChanged } from './layered-map.js'
import { LISTED_AT_ONCE, signVote, type OwnVote } from './own-votes.js'
import { domainFinalityAt, registryAt } from './datalog-authority.js'
import { inCircle } from './circles.js'
import { checkpointBeside, rootNamed, rootsList, showRoot, signersOf } from './signed-root.js'
import { checkRoot, type ShownEntry } from '@chronolog/state-tree/signers'
import { MAX_SIGNERS } from '@chronolog/authority'
import { isSeatGroup } from './authority-seats.js'
import { seatBoxProblem, seatNames } from './seat-secrets.js'
import { laneSegments, SessionLanes, type LaneSegment } from './log-session-lane.js'
import { isSequencePolicy, packCertificate, sequenceBatchDigest, sequenceMembers, unpackCertificate, type PackedCertificate, type SequenceCertificate } from './settled-sequence.js'
import { NOTICE_RESULT_BYTES, NOTICE_RESULT_COUNT, packResults, packResultsFromNodes, type ResultNode } from './log-result-nodes.js'
import { encodeLogWire } from './log-wire.js'
import { NegentropyIndex } from './negentropy-index.js'
import type { AuthorityChange, GivenEntry, JointEntry, SubmitTogetherResult, DomainRecord, DomainLogGenesis, EntryReceipt, StoredLogEntry, LogCheckpoint, OfferedCheckpoint, PublishedCheckpoint, PullAfterResponse, BootRequest, BootCheckpoint, BootResponse, PublishedExportView, ExportedViewPage, ExportedViewLookupBundle, ExportedViewRangeBundle, SubmitEntryResult, RestoreStep, RestoreProgress, RestorePage, TransferredCasNode, PutContentRequest, PendingEntry, RelayedSignal, LogServiceInfo, OpenLogParams, AuthorityFactResult, CertificatePage } from './log-session-types.js'
import {
  type LogPrincipalIdentity,
  createLogIdentity,
  type GroupLockbox,
  pseudonymHash,
} from './log-session-identity.js'
import { assertForkBaseBeforeGenesis, familyAdmission, type FamilyRefusal, authorityGenesisOf, isOpen, logRecordsOf, genesisRecordOf, finalityOf, genesisRegistersOf } from './log-session-genesis.js'
import { standingOf, type LogStanding } from './authority-standing.js'
import { MAX_LOCKBOX_PRESENCE, MAX_EXPORTED_VIEW_READ, EXPORTED_VIEW_PAGE_BYTES, RESTORE_PAGE_ENTRIES, DEFAULT_INGRESS_WINDOW_MS, REQUEST_FRESHNESS_MS, PULL_HAVE_MAX, PULL_PAGE_ENTRIES, BOOT_DELTA_ENTRIES, SUBMIT_BATCH_ENTRIES, LOG_BATCH_BYTES, acceptsDeflate, LOG_SERVICE_CONTENT_BATCH_BYTES, LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES, LOG_CHANGED_SIGNAL, LOG_SERVICE_CONTENT_CLOSURE_NODES, LOG_SERVICE_CONTENT_READ_AHEAD, LOG_SERVICE_CONTENT_READ_AHEAD_MAX, LOG_SERVICE_HOLDS_CONTENT_HASHES, NOTICE_MAX_ENTRIES, PUT_CERTIFICATES_BATCH, noticeTag, noticeForGuest, type LogChangeNotice, errorMessage, type LogServiceMethod } from './log-session-wire-limits.js'
import { CHRONOLOG_PROTOCOL, isCircle } from '@chronolog/protocol'
import { LogStoreKeys, type StoredGenesis, ofThisBuild, type OfThisBuild, encodeRecord, decodeRecord, type StoredAuthority, type StoredLogMeta, ContentState, contentNamer, type ContentMark } from './log-session-storage.js'
import { genesisBytes, isGenesisOf, readGenesis } from './genesis-parts.js'
import { contentRootOf } from './content-bytes.js'
import { PICTURE_MAX_BYTES, type PictureSet } from './picture.js'
import { signedPicture } from './published-picture.js'
import {
  LogSignalAuthorUnknownError, atReceiverClock, checkPresenceChain, decodePresenceTick, isPresenceTick, signalClockOffset, checkLogSignalFrame, decodeLogSignalFrame,
  type LogSignalFrame, type PresenceTick,
} from './log-signal-frame.js'
/** A guest fact the service counts (`EntryKeys.guests`); its limits are those of the authority as it stands when it is counted. */
type HeldGuestFact = Omit<GuestQuotaItem, 'limits' | 'decided'> & { readonly domain: string }

/** A signer's key as it is stored with a log. `first`: the storage position of the first thing it signed there, null as long as that is only requests. */
type StoredKey = readonly [scheme: string, key: Uint8Array, first: string | null]
interface KnownKey { readonly key: Uint8Array; readonly first: string | null; readonly stored: boolean }

interface HostLogState {
  readonly genesis: DomainLogGenesis
  /** `StoredLogMeta.store`. */
  readonly store: string
  /** The authority registers folded in authored order from every authority fact held (provisional: replicas decide finality). */
  authority: AuthorityRegisters
  authorityEval: ReferenceResult
  authorityEvalFor: AuthorityRegisters
  /** The authored-order fold behind `authority`, built on first use and dropped when an authority fact arrives. */
  fold: AuthorityFold | null
  /** Names the stored state of the authority: the hash of the state before and the rows a statement changed. */
  authorityVersion: string
  /** Ingress events of the current rate window only. */
  ingressEvents: Array<{ readonly principal: string; readonly eventId: string; readonly time: number }>
  deleted: boolean
  /** `StoredLogMeta.restored`. */
  restored: boolean
  /** Whom this service votes as (`#voterOf`). */
  voter?: Voter
}

/** The key this service votes with in a log, after the step `under`, and what it signed there. */
interface Voter { readonly under: string; readonly key: LogPrincipalIdentity; readonly journal: ProtocolStepJournal }

/** The authority domain folded in authored order: the registers after each author time. */
interface AuthorityFold {
  /** Ascending author times, each with the registers after every fact at or before it. */
  readonly times: readonly number[]
  readonly registers: readonly AuthorityRegisters[]
  readonly latestTimeMs: number
  /** Keys known to hold (or not) a voting role at some authority state (`#maySign`). */
  readonly signers: Map<string, boolean>
}

/** What waits for this service's word (`#countDays`), by ask: since when a key stands behind it, when this service saw that, and whether the log refused its word. And the last step after which it gave one. */
interface CountedDays {
  readonly seen: Readonly<Record<string, { readonly since: number; readonly at: number; readonly refused?: true }>>
  readonly signed: string | null
}

/** A copy of an entry and its date, or null where the entry shows none. */
type Listed = readonly [copy: string, at: number | null]
/** What this service, as one of a domain's voters, has said there (`vote`). */
interface VoteDuty {
  /** The key whose duty it is. What that signed last is in its journal (`Voter`). */
  readonly by: PrincipalId
  /** What it has closed: it lists nothing dated up to then any more. */
  readonly closed: number
  /** The entry cursor (storage order) through which entries were listed or deferred. */
  readonly cursor: string
  /** Entries dated ahead of the clock when reached: listed once due. */
  readonly deferred: readonly Listed[]
  /**
   * Entries that hide their date, and until when it can lie ahead. A listing counts only from the entry's date on,
   * so every vote up to then lists them again.
   */
  readonly hidden: readonly (readonly [copy: string, untilMs: number])[]
  /** When a vote next closes a window behind a listed entry (null: none open). */
  readonly closeAtMs: number | null
  /**
   * Author times of entries reached (the time reached if hidden), ascending and thinned out
   * (`markWrites`): every other domain this service votes on is closed past each (`#closeDomains`).
   */
  readonly marks?: readonly number[]
  /**
   * How far a vote closed that found an entry after its window: it decides the writes around
   * it, which the entry's author may wait for, once the authority domain is closed as far. Only that one, once.
   */
  readonly lateMs?: number
  /**
   * When `by` began in a log with a past. It closes nothing for the length of a window from then, so that whoever has votes
   * of the keys before it, or entries this service lost, can bring them.
   */
  readonly sinceMs?: number
}
/** From when a voter closes anything (`VoteDuty.sinceMs`). */
const closesFrom = ({ sinceMs }: VoteDuty, { slackMs }: ResolvedSettlement): number => (sinceMs === undefined ? Number.NEGATIVE_INFINITY : sinceMs + slackMs)
/** A domain of a log this service votes in: how long a fact of it waits, and the policy this service votes by (null: others do). */
interface VotedDomain { readonly domain: string; readonly windowMs: number; readonly signs: ResolvedSettlement | null }
const NO_DUTY: Omit<VoteDuty, 'by'> = { closed: -1, cursor: '', deferred: [], hidden: [], closeAtMs: null }
/** A vote this service gave (`vote`). */
export interface ServiceVote extends OwnVote { readonly domain: string }

/** Most entries a run of `vote` lists of one domain, and reads of one that others vote on. */
const VOTE_RUN_ENTRIES = 64 * LISTED_AT_ONCE, WATCH_RUN_ENTRIES = 4096
/** A window is sealed in about this many steps while writes go on, and once behind the last. */
const SEALS_PER_WINDOW = 8
/**
 * `marks` with the author times of more entries. Between the first and the last, two marks are never
 * closer than `step`, so a busy domain keeps few; the last is always the latest entry's. Nothing is
 * lost: sealing past a mark seals past every entry before it. So of the marks that every window
 * (`longestMs`) has passed by `now` only the latest counts, and a duty holds about ten of them however
 * long the log's history is.
 */
function markWrites(marks: readonly number[], times: Iterable<number>, longestMs: number, now: number): readonly number[] {
  const step = longestMs / SEALS_PER_WINDOW
  const kept = [...marks]
  for (const t of [...times].sort((a, b) => a - b)) {
    if (kept.length > 0 && t <= kept.at(-1)!) continue
    // The last mark moves on until it is a step past the one before it; then it stays
    if (kept.length > 1 && kept.at(-1)! - kept.at(-2)! < step) kept.pop()
    kept.push(t)
  }
  return kept.slice(Math.max(0, kept.findLastIndex(t => t + longestMs <= now)))
}

// Do not release the service transaction on the first failure while another
// read still uses it. Surface failures in argument order, independent of timing.
async function readTogether<T extends readonly unknown[]>(...reads: { [K in keyof T]: Promise<T[K]> }): Promise<T> {
  const results = await Promise.allSettled(reads)
  return results.map(result => {
    if (result.status === 'rejected') throw result.reason
    return result.value
  }) as unknown as T
}

/** Where entries, their author-time index and what this service owes as a voter live, beside `LogStoreKeys`. */
/** So many logs' authorities stand ready as trees for the logs that go by them. */
const MAX_TREES = 8
/** A root of the authority that a signer signed, and the vote it stands in. */
interface SignedRights { readonly copy: string; readonly under: StepName; readonly through: number; readonly root: string }
const EntryKeys = {
  /** Entries in storage order (the service's own sequence, an unsigned paging cursor). */
  entries: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/e/`,
  /** Entries by the author time they show (hidden ones by when they could at latest be dated). */
  byTime: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/t/`,
  /** Certificates of a `settled-sequence` domain, by height and batch digest. */
  certificates: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/qc/`,
  certificate: (logId: string, domain: string, height: number, digest: string) => `${LogStoreKeys.domain(logId, domain)}/qc/${logTimeKey(height)}-${digest}`,
  /** The certificates of one step at one height (two prove the members' fault). */
  certificateSlot: (logId: string, domain: string, step: string, height: number) => `${LogStoreKeys.domain(logId, domain)}/qs/${step}/${logTimeKey(height)}`,
  /** The certificates that go on from another step's batch, of one step: two prove the fault of whoever orders under it. */
  certificateFirsts: (logId: string, domain: string, step: string) => `${LogStoreKeys.domain(logId, domain)}/qf/${step}`,
  /** `CertificateTip`. */
  certificateTip: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/qt`,
  /** The certificates that contradict another one (evidence), by their keys. */
  contested: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/qe/`,
  duty: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/duty`,
  /** The logs that owe a vote with no further write, and when (service clock): a service that starts wakes just these. */
  owed: 'vote-owed/',
  nextVote: (logId: string) => `vote-owed/${logId}`,
  /** The logs that go by this one's authority (docs/SHOWN.md §4), by their ids; the latest root of it that each signer signed; and those whose followers are owed news. */
  followers: (logId: string) => `followers/${logId}/`,
  signedRights: (logId: string) => `${LogStoreKeys.log(logId)}rights/`,
  newsOwed: 'news-owed/',
  /** What waits for this service's word on who signs (`CountedDays`). */
  counted: (logId: string) => `${LogStoreKeys.log(logId)}signers-counted`,
  checkpoint: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}cp/${encodeURIComponent(domain)}`,
  /** What each signer offers as the domain's checkpoint, by its id, until enough of them signed the same. */
  offeredCheckpoints: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}cpf/${encodeURIComponent(domain)}`,
  /** Set while the domain's current checkpoint may still hold what the log withdrew or hid since: its bundle goes with the next one. */
  outdatedCheckpoint: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}cpo/${encodeURIComponent(domain)}`,
  pruned: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}pruned/${encodeURIComponent(domain)}`,
  /** Guest facts held, by author time (log-guest-quota.ts): what the guest limits count. */
  guests: (logId: string) => `${LogStoreKeys.log(logId)}gq/`,
  /** The latest sign-in a guest's accepted facts carried (`SignedInGuest`), by signer: who may use signals as a signed-in guest. */
  signedInGuest: (logId: string, signerHex: PrincipalId) => `${LogStoreKeys.log(logId)}sg/${signerHex}`,
} as const

/** What a `publish_export` request describes: the whole view, or `changes` to its latest cut (O(changed) for the service). */
export interface ExportedViewBody {
  readonly domain: string
  readonly viewName: string
  readonly entries?: readonly (readonly [string, Uint8Array])[]
  readonly changes?: { readonly set: readonly (readonly [string, Uint8Array])[]; readonly removed: readonly string[] }
  readonly keyMode?: ProllyKeyMode
}

/** How many keys a service remembers, for all its logs. */
const KEYS_REMEMBERED = 4096
/** Who signed, by the id of the key. */
const idOf = (key: Uint8Array): PrincipalId => principalOf(bytesToHex(key))

/** The end of the longest chain held, by its last batch: under the log's last step once a batch of it came. */
interface CertificateTip { readonly height: number; readonly head: string; readonly step: StepName }

/** Most contradicting certificates one page carries. */
const MAX_EVIDENCE_CERTIFICATES = 8
/** Most bytes of a finality verifier's program. */
const MAX_VERIFIER_BODY_BYTES = 16 << 20

const NO_CONTENT: ContentMark = [ContentState.NONE, 0, 0]
/** How long an upload may take until a root takes its nodes in. */
const LOOSE_CONTENT_MS = 24 * 60 * 60 * 1000
/** Nodes a log notes as lost at most: the rest it notes as it finds these again. */
const MAX_LOST_CONTENT = 4096
/** Whether a log has the node and everything under it. While some node is `lost`, only a leaf shows that by itself. */
const heldWhole = (state: number, hash: string, lost: ReadonlySet<string>): boolean =>
  state >= (lost.size === 0 ? ContentState.WHOLE : ContentState.LEAF) && !lost.has(hash)
/** Nodes read together while content is dropped. */
const CONTENT_DROP_PARALLEL = 32

const receiptOf = ({ id, copy, at }: StoredLogEntry): EntryReceipt => ({ id, copy, at })
const withoutBytes = ({ entry: _, ...row }: StoredLogEntry): StoredLogEntry => row

/** The copies a pull says its asker has (`pullAfter`'s `have`). */
function haveOf(have: unknown): ReadonlySet<string> {
  if (have === undefined) return NONE_HELD
  if (!Array.isArray(have) || have.length > PULL_HAVE_MAX || !have.every(copy => typeof copy === 'string' && /^[0-9a-f]{64}$/u.test(copy))) throw new Error('PULL_HAVE_INVALID')
  return new Set(have as string[])
}
const NONE_HELD: ReadonlySet<string> = new Set()

/** Where a reader stands: the store that said so (`StoredLogMeta.store`), and a place in the order things were stored, or first in the order of their times. */
const CURSOR = /^([0-9a-f]{8})\.(?:s(\d{15})|t(\d{15})\.(\d{15}-(?:[0-9a-f]{64}|~)))$/u
/** The place in the store up to which the holder of a cursor has everything. None for one of another store, or who started from a signed state. */
const readUpTo = ({ store }: Pick<HostLogState, 'store'>, cursor = ''): string => { const at = CURSOR.exec(cursor); return at?.[1] === store ? at[2] ?? '' : '' }
const newStoreName = (): string => bytesToHex(crypto.getRandomValues(new Uint8Array(4)))
/** The requests that only read. */
const READS: Readonly<Record<HostRequestAction, boolean>> = {
  read: true, standing: true, fetch_lockbox: true, list_lockboxes: true, lockbox_presence: true,
  // It opens a stream, and its relay remembers it (`#checkSignalRequest`)
  signal_poll: false,
  store_lockboxes: false, publish_checkpoint: false, publish_export: false, delete_log: false, restore_log: false, put_content: false,
}

/** The date an entry shows, or null where its author is hidden. */
function shownAuthorTime({ entry, at }: StoredLogEntry): number | null {
  return entry === undefined || decodeAnyEntry(entry).head.at !== null ? at : null
}

interface SubmitWaiter {
  readonly items: readonly GivenEntry[]
  readonly resolve: (results: readonly SubmitEntryResult[]) => void
  readonly reject: (err: unknown) => void
}

/**
 * Who asks for what is not open to anybody (`isOpen`): a signed `read` request by a reader of the log. One serves for every
 * read of the log until it is `REQUEST_FRESHNESS_MS` old. Each read asks anew whether its signer may read that domain.
 */
export interface LogReader {
  readonly reader?: SignedHostRequest<null>
}

/** `new LogService(options)`. An unknown key is refused (`OPTION_UNKNOWN:<key>`). */
export interface LogServiceOptions {
  readonly identity?: LogPrincipalIdentity
  readonly store?: BytesStore
  readonly now?: () => number
  /**
   * Where devices reach this service over a network: its web origins (`https://pages.example`), or a rule for them.
   * A signed request names the place it was made for, and is refused anywhere else (`REQUEST_ELSEWHERE`), so that nobody
   * who gets one can use it here. Name only what leads to this service. In process none is needed (`address`).
   */
  readonly origins?: readonly string[] | ((origin: string) => boolean)
  /**
   * Accounts this service no longer serves on a log (say, an agent whose grant was revoked):
   * requests signed by their devices and entries they sign, changes of the authority and votes included, are refused at once
   * (`PRINCIPAL_SUSPENDED`), before an administrator removes them on the log itself.
   */
  readonly suspendedAccount?: (logId: string, accountId: string) => boolean
  /** Group submits into storage batches under load (0: no delay). */
  readonly batchWindowMs?: number
  /**
   * The heavy builtins a log's page uses, as the hosting service knows it (a SQL page, a VM page):
   * sent in the boot answer (`BootResponse.prefetch`) so clients start loading them with the boot.
   */
  readonly prefetch?: (logId: string) => readonly string[] | undefined
  /**
   * Vote in logs whose settlement policy names this service's key, after they change and when a
   * window closes (default true). `false`: only when `vote` is called.
   */
  readonly autoVote?: boolean
  /**
   * Where this service notes what it signed, before a vote goes out: a store that is not lost, or set back, together
   * with `store`. After that it knows by it whether a log came back with all its votes, and goes on, or asks for
   * another key (docs/FINALITY.md). Without one the notes lie in `store` beside the log.
   */
  readonly voteStore?: BytesStore
  /**
   * Public content held beyond any one log: an operator's store of admitted images, shared by every
   * log it hosts (docs/PERFORMANCE.md#shared-content-one-copy-per-host). `getContent` reads through to it,
   * `holdsContent` and the declared-content check take its whole graphs as held, and `putContent`
   * accepts its roots. The service never writes or deletes it.
   */
  readonly sharedContent?: SharedContentSource
  /**
   * Optional bounded cache of immutable `(logId, authorityVersion)` register + evaluation snapshots
   * (`createLogAuthorityCache`), shared across stateless per-request `LogService` instances in one
   * isolate so repeated requests skip scanning register rows and re-evaluating Datalog authority.
   */
  readonly authorityCache?: LogAuthorityCache
}

/** Opaque isolate-scoped cache of immutable `(logId, authorityVersion)` authority snapshots. */
export interface LogAuthorityCache {
  readonly maxEntries: number
  readonly entries: Map<string, {
    readonly registers: AuthorityRegisters
    readonly authorityEval: ReferenceResult
    fold?: { readonly times: readonly number[]; readonly registers: readonly AuthorityRegisters[]; readonly latestTimeMs: number }
  }>
}

/** Create a bounded cache of immutable `(logId, authorityVersion)` authority snapshots for stateless hosts. */
export function createLogAuthorityCache(maxEntries = 64): LogAuthorityCache {
  return { maxEntries: Math.max(1, Math.floor(maxEntries)), entries: new Map() }
}

/**
 * Public CAS nodes shared by the logs of one host (and readable by others): read only to the
 * service. A reader checks every node against its hash, so nothing here is trusted.
 */
export interface SharedContentSource {
  /** The nodes, in the CAS store layout (`cas/pub/<hash>`). */
  readonly store: BytesStore
  /**
   * Whether the whole graph under `hash` is held (an admitted root, or a node under one). Asked of
   * nodes a log lacks; it should answer from an index, never by walking the graph.
   */
  holdsWhole(hash: string): Promise<boolean>
  /**
   * Optional batched form of `holdsWhole`: returns a boolean per hash in the same order, avoiding
   * repeated per-hash index/R2 checks on 256-hash `holdsContent` probes.
   */
  holdsManyWhole?(hashes: readonly string[]): Promise<readonly boolean[]>
}

const readOnlySharedWrite = (): Promise<never> => Promise.reject(new Error('SHARED_CONTENT_READ_ONLY'))

/**
 * Expose a public parent log's store as a read-only `SharedContentSource` for its forked
 * child logs on the same host. Only reads `cas/pub/<hash>` nodes and what the parent holds whole,
 * so forked child logs inherit immutable public content (OS images, warm process
 * templates, VFS trees) with zero browser download/re-upload.
 */
export function parentLogSharedContentSource(params: {
  readonly logId: string
  readonly store: BytesStore
}): SharedContentSource {
  const { logId, store: parent } = params
  const isPubCasKey = (key: string): boolean => key.startsWith('cas/pub/')
  const holdsManyWhole = async (hashes: readonly string[]): Promise<readonly boolean[]> => {
    if (hashes.length === 0) return []
    const keys = hashes.map(h => LogStoreKeys.content(logId, h))
    return (await readBytesMany(parent, keys)).map(raw => raw !== null && decodeRecord<ContentMark>(raw)[0] >= ContentState.WHOLE)
  }
  return {
    store: {
      get: key => (isPubCasKey(key) ? parent.get(key) : Promise.resolve(null)),
      getMany: async keys => {
        const pubIndices: number[] = []
        const pubKeys: string[] = []
        for (let i = 0; i < keys.length; i++) {
          const k = keys[i]!
          if (isPubCasKey(k)) { pubIndices.push(i); pubKeys.push(k) }
        }
        const out = new Array<Uint8Array | null>(keys.length).fill(null)
        if (pubKeys.length === 0) return out
        const got = await readBytesMany(parent, pubKeys)
        for (let i = 0; i < pubIndices.length; i++) out[pubIndices[i]!] = got[i] ?? null
        return out
      },
      put: readOnlySharedWrite,
      delete: readOnlySharedWrite,
    },
    holdsWhole: async hash => (await holdsManyWhole([hash]))[0] ?? false,
    holdsManyWhole,
  }
}

/**
 * Chain multiple read-only `SharedContentSource`s in priority order (e.g. host-wide admitted image
 * packs first, then public ancestor log CAS stores for same-host forks).
 */
export function composeSharedContentSources(sources: readonly SharedContentSource[]): SharedContentSource {
  if (sources.length === 1) return sources[0]!
  const holdsManyWhole = async (hashes: readonly string[]): Promise<readonly boolean[]> => {
    const out = new Array<boolean>(hashes.length).fill(false)
    if (hashes.length === 0 || sources.length === 0) return out
    let pending = hashes.map((_, i) => i)
    for (const src of sources) {
      if (pending.length === 0) break
      const asked = pending.map(i => hashes[i]!)
      const flags = src.holdsManyWhole !== undefined
        ? await src.holdsManyWhole(asked)
        : await Promise.all(asked.map(h => src.holdsWhole(h)))
      const next: number[] = []
      for (let j = 0; j < pending.length; j++) {
        if (flags[j]) out[pending[j]!] = true
        else next.push(pending[j]!)
      }
      pending = next
    }
    return out
  }
  return {
    store: {
      get: async key => {
        for (const src of sources) {
          const got = await src.store.get(key)
          if (got !== null) return got
        }
        return null
      },
      getMany: async keys => {
        const out = new Array<Uint8Array | null>(keys.length).fill(null)
        if (keys.length === 0 || sources.length === 0) return out
        let pending = keys.map((_, i) => i)
        for (const src of sources) {
          if (pending.length === 0) break
          const asked = pending.map(i => keys[i]!)
          const got = src.store.getMany
            ? await src.store.getMany(asked)
            : await Promise.all(asked.map(k => src.store.get(k)))
          const next: number[] = []
          for (let j = 0; j < pending.length; j++) {
            const val = got[j] ?? null
            if (val !== null) out[pending[j]!] = val
            else next.push(pending[j]!)
          }
          pending = next
        }
        return out
      },
      put: readOnlySharedWrite,
      delete: readOnlySharedWrite,
    },
    holdsWhole: async hash => (await holdsManyWhole([hash]))[0] ?? false,
    holdsManyWhole,
  }
}

const TRANSFER_CACHE_MAX_BYTES = 16 * 1024 * 1024
const LOG_SERVICE_OPTIONS = optionKeys<LogServiceOptions>()(['identity', 'store', 'now', 'origins', 'suspendedAccount', 'batchWindowMs', 'prefetch', 'autoVote', 'voteStore', 'sharedContent', 'authorityCache'])

/**
 * The service stores and relays signed facts and serves content, checkpoints and views. It
 * orders nothing and finalizes nothing: readers fold facts in authored order and decide finality from
 * the votes of the voters its settlement policy names (docs/FINALITY.md). The service votes itself
 * only where the policy names its key; its storage sequence is an unsigned paging cursor.
 */
/**
 * Whether the author of `entry` may sign its execution claims: `decide` on the page under the
 * latest authority, judged at the entry's date (by the credential it carries, for a key that
 * has not joined). Replicas judge each claim exactly so (`claimAllowed`, log-session-derivations.ts).
 * A member's entry is taken whatever its claims (replicas keep its commands and ignore a claim it may
 * not sign); a key that has not joined is refused a claim it may not sign (`#guestOf`).
 */
function claimsDecided(log: HostLogState, entry: LogEntry): boolean {
  return canDecideDerivation(authorityGenesisOf(log.genesis), log.authority, entry.by, { entry, timeMs: entry.head.at! })
}

/** One to store, read: with the keys of who signed it, and what it says, if everybody may know. */
type NewEntry = Omit<PendingEntry, 'pendingIndex'>
/** An entry of the authority that waits until its device shows that it governs the log (`LogStoreKeys.adding`). */
interface WaitingEntry { readonly row: StoredLogEntry; readonly keys: readonly WholeKey[] }
/** What somebody gave, read; nothing of it is checked yet but its form. `holds`: whether its signatures do. */
interface ReadEntry { readonly row: StoredLogEntry; readonly outer: OuterEntry; readonly said: LogEntry | null; readonly keys: readonly WholeKey[] }

/** Whose signatures a given entry has. `keyOf`: the keys that came beside it and those the log has. */
interface GivenSigners {
  readonly outer: OuterEntry
  readonly keyOf: KeyOf
  readonly holds: () => boolean
  /** It came without some key, and with those here it doesn't hold: either the key isn't here or the signature is wrong. Nobody is told which. */
  readonly needsKey: () => boolean
}

/** What is left of an entry whose content the log took back or no longer keeps. The caller checks that it did. */
const isStub = (spec: DomainRecord, { domain, label, id, copy, at }: StoredLogEntry): boolean =>
  domain !== AUTHORITY_DOMAIN && label === domainLabel(spec) && [id, copy].every(hash => typeof hash === 'string' && /^[0-9a-f]{64}$/u.test(hash)) && Number.isSafeInteger(at) && at >= 0

const KEY_NEEDED = Object.freeze({ ok: false, code: 'KEY_NEEDED', reason: 'it does not hold without the keys of those who signed it: give them with it' } as const)
const SIGNATURE_WRONG = 'The entry\'s signatures do not hold for the keys given with it'
/** What an entry of somebody who has not joined may say beside its commands. */
const GUEST_NOTES: ReadonlySet<string> = new Set(['credential', 'guest_name', 'preview', 'claim'])
const suspended = (id: PrincipalId) => ({ ok: false, code: 'PRINCIPAL_SUSPENDED', reason: `Principal ${id.slice(0, 12)} is suspended on this service` } as const)
const STRANGER = Object.freeze({ ok: false, code: 'UNAUTHORIZED', reason: 'not on this log' } as const)
/** Undoes a joint write (`submitTogether`): the entry refused, and why. */
class JointRefusal extends Error {
  constructor(readonly index: number, readonly refusal: Extract<SubmitTogetherResult, { readonly ok: false }>['refusal']) {
    super(`${refusal.code}${'reason' in refusal ? `: ${refusal.reason}` : ''}`)
  }
}

/** A genesis somebody sent, as it will be read from the store: its own fields and no others, each in its place. */
function asRead(genesis: DomainLogGenesis): DomainLogGenesis {
  if (!isGenesisOf(genesis, genesis.logId)) throw new Error('GENESIS_INVALID: the log id does not hash the genesis')
  return readGenesis(genesisBytes(genesis))
}

/** What a service needs of its store: a batch goes in one step, and keys are read in order. */
type ServiceStore = BytesStore & Required<Pick<BytesStore, 'conditionalBatch' | 'iteratePrefix'>>

export class LogService {
  /** Zero `blindHostMode`: the service is simply a participant holding only `'public'`! */
  readonly heldLabels: ReadonlySet<FactLabel> = new Set<FactLabel>(['public'])
  readonly capabilities = Object.freeze({
    sequence: true,
    index: true,
    store: true,
    deliver: true,
  })
  readonly identity: LogPrincipalIdentity
  readonly store: ServiceStore
  /** The store's content, for the host to read. The service itself reads and writes it within a call (`#cas`). */
  cas: ContentAddressedStore
  #cas: ContentAddressedStore
  /** The store as a call sees it: what it writes is committed with everything else it does. */
  readonly #callStore: BytesStore = {
    get: async key => this.#tx?.get(key) ?? this.store.get(key),
    getMany: async keys => {
      const own = keys.map(key => this.#tx?.get(key) ?? null)
      const read = keys.filter((_, i) => own[i] === null)
      const stored = read.length === 0 ? [] : await readBytesMany(this.store, read)
      let at = 0
      return own.map(value => value ?? stored[at++] ?? null)
    },
    put: async (key, value) => { this.#tx_().set(key, Uint8Array.from(value)) },
    putMany: async entries => { for (const { key, value } of entries) this.#tx_().set(key, Uint8Array.from(value)) },
  }
  /** This call deleted content or failed: `#cas` starts anew, or it would take a node sent again as stored. */
  #contentChanged = false
  /** Content shared beyond one log (`LogServiceOptions.sharedContent`): read through, never written. */
  readonly #shared: {
    readonly cas: ContentAddressedStore
    readonly holdsWhole: (hash: string) => Promise<boolean>
    readonly holdsManyWhole?: (hashes: readonly string[]) => Promise<readonly boolean[]>
  } | null
  readonly #authorityCache: LogAuthorityCache | null

  /** Logs loaded from the store, by id. */
  readonly #logs = new Map<string, HostLogState>()
  /** The writes of the call in progress, committed together when it returns. */
  #tx: Map<string, Uint8Array | null> | null = null
  readonly #isOrigin: (origin: string) => boolean
  #queue: Promise<unknown> = Promise.resolve()
  #seq: number | null = null

  /** Wall clock that signed requests are checked against (not a log's logical clock). */
  readonly #now: () => number
  readonly #batchWindowMs: number
  /** Submits waiting to share a storage batch, by log and domain (`submitEntries`). */
  readonly #submitQueues = new Map<string, { waiters: SubmitWaiter[]; scheduled: boolean }>()
  /** When each log and domain last committed a batch (wall clock). */
  readonly #lastBatchAt = new Map<string, number>()
  readonly #suspendedAccount: ((logId: string, accountId: string) => boolean) | null
  readonly #prefetch: ((logId: string) => readonly string[] | undefined) | null
  readonly #autoVote: boolean
  /** What this service signed (`voteStore`); beside the logs it is written in the call's own step. */
  readonly #voteStore: BytesStore
  /** The next voting pass scheduled per log (`#scheduleVote`). */
  readonly #voteTimers = new Map<string, { readonly at: number; readonly timer: ReturnType<typeof setTimeout> }>()

  constructor(options?: LogServiceOptions) {
    assertKnownOptions(options, LOG_SERVICE_OPTIONS, 'LogService')
    this.#now = options?.now ?? Date.now
    this.#autoVote = options?.autoVote ?? true
    this.#voteStore = options?.voteStore ?? {
      ...this.#callStore,
      keys: prefix => this.#keys(prefix ?? ''),
      conditionalBatch: async (condition, changes) => {
        const held = condition === null ? null : await this.#getBytes(condition.key), expected = condition?.expected ?? null
        if (held === null ? expected !== null : expected === null || compareBytes(held, expected) !== 0) return false
        for (const { key, value } of changes) this.#tx_().set(key, value)
        return true
      },
    }
    this.#prefetch = options?.prefetch ?? null
    this.#batchWindowMs = Math.max(0, Math.min(10_000, Math.floor(options?.batchWindowMs ?? 0)))
    this.#suspendedAccount = options?.suspendedAccount ?? null
    const origins = options?.origins ?? []
    this.#isOrigin = typeof origins === 'function' ? origins : origin => origins.includes(origin)
    this.identity = options?.identity ?? createLogIdentity()
    const store = options?.store ?? new MemoryBytesStore()
    if (!store.conditionalBatch || !store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must write a batch in one step and iterate prefixes')
    this.store = store as ServiceStore
    this.cas = new ContentAddressedStore({ store: this.store })
    this.#cas = new ContentAddressedStore({ store: this.#callStore })
    const shared = options?.sharedContent
    this.#shared = shared === undefined ? null : {
      cas: new ContentAddressedStore({ store: shared.store }),
      holdsWhole: hash => shared.holdsWhole(hash),
      ...(shared.holdsManyWhole !== undefined ? { holdsManyWhole: (hashes: readonly string[]) => shared.holdsManyWhole!(hashes) } : {}),
    }
    this.#authorityCache = options?.authorityCache ?? null
    if (this.#autoVote) void this.#resumeVotes().catch(() => undefined)
  }

  // --- Store and calls ---

  /** The authority changes of the call in progress: `authorityListener` hears of them once they are stored. */
  readonly #authorityChanges: [logId: string, change: AuthorityChange][] = []
  /** Logs the current run read or changed. */
  readonly #touched = new Set<string>()
  /** Guests' content uploads in the current window, by log (`#countGuestUpload`). */
  readonly #guestWindows = new Map<string, { bucket: number; windowMs: number; counts: Map<string, number> }>()

  /**
   * Run one call alone and commit its writes together. A call that throws writes nothing, and the
   * logs it touched are loaded again from the store.
   */
  #run<T>(fn: () => Promise<T> | T): Promise<T> {
    const queued = performance.now()
    const next = this.#queue.then(async () => {
      const started = performance.now()
      perfMax('service.queue.wait.maxMs', started - queued)
      this.#tx = new Map()
      try {
        const out = await fn()
        const tx = this.#tx
        this.#tx = null
        // One step, whatever the size: the store has all of the call or nothing
        if (tx.size > 0) await this.store.conditionalBatch(null, [...tx].map(([key, value]) => ({ key, value })))
        for (const change of this.#authorityChanges) {
          // The operator's listener never undoes a stored fact
          try { this.authorityListener?.(...change) } catch { /* its own fault */ }
        }
        // Nor does a notice that fails: whoever misses one syncs later
        try { this.#noticeAppended() } catch { this.#announced.clear() }
        return out
      } catch (err) {
        // What this run changed in memory is not stored: drop the logs it read, so they load
        // again from the store. Every other log stays cached.
        this.#tx = null
        this.#contentChanged = true
        for (const logId of this.#touched) this.#logs.delete(logId)
        for (const place of this.#keysPut) this.#knownKeys.delete(place)
        this.#seq = null
        this.#appended.clear()
        this.#announced.clear()
        throw err
      } finally {
        this.#authorityChanges.length = 0
        if (this.#contentChanged) {
          this.cas = new ContentAddressedStore({ store: this.store })
          this.#cas = new ContentAddressedStore({ store: this.#callStore })
        }
        this.#contentChanged = false
        this.#touched.clear()
        this.#keysPut.clear()
        // How long this run held the queue every other request waits behind (docs/PERFORMANCE.md)
        const held = performance.now() - started
        perfCount('service.queue.runs')
        perfCount('service.queue.hold.ms', held)
        perfMax('service.queue.hold.maxMs', held)
      }
    })
    this.#queue = next.catch(() => undefined)
    return next
  }

  #tx_(): Map<string, Uint8Array | null> {
    if (this.#tx === null) throw new Error('LOG_SERVICE_NO_CALL: a write outside a service call')
    return this.#tx
  }

  #put(key: string, value: unknown): void {
    this.#tx_().set(key, encodeRecord(value))
  }

  #del(key: string): void {
    this.#tx_().set(key, null)
  }

  async #getBytes(key: string): Promise<Uint8Array | null> {
    const pending = this.#tx?.get(key)
    if (pending !== undefined) return pending
    return this.store.get(key)
  }

  async #get<T>(key: string): Promise<T | null> {
    const bytes = await this.#getBytes(key)
    return bytes === null ? null : decodeRecord<T>(bytes)
  }

  async #getMany<T>(keys: readonly string[]): Promise<(T | null)[]> {
    const tx = this.#tx
    const fromStore = keys.filter(k => !tx?.has(k))
    const stored = fromStore.length === 0 ? [] : await readBytesMany(this.store, fromStore)
    const byKey = new Map(fromStore.map((k, i) => [k, stored[i] ?? null]))
    return keys.map(k => {
      const bytes = tx?.has(k) ? tx.get(k)! : byKey.get(k)!
      return bytes === null ? null : decodeRecord<T>(bytes)
    })
  }

  /** The records under `prefix`, in key order, with the call's own writes applied. */
  async #scan(prefix: string): Promise<BytesStoreEntry[]> {
    const out = new Map<string, Uint8Array>()
    for await (const e of this.store.iteratePrefix(prefix)) out.set(e.key, e.value)
    for (const [key, value] of this.#tx ?? []) {
      if (!key.startsWith(prefix)) continue
      if (value === null) out.delete(key)
      else out.set(key, value)
    }
    return [...out.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([key, value]) => ({ key, value }))
  }

  /** The next storage position. */
  async #nextSeq(): Promise<number> {
    if (this.#seq === null) this.#seq = (await this.#get<number>(LogStoreKeys.seq)) ?? 0
    this.#seq += 1
    this.#put(LogStoreKeys.seq, this.#seq)
    return this.#seq
  }

  /** The keys under `prefix`, in order, with the call's own writes applied: no values are read where the store can list keys. */
  async #keys(prefix: string): Promise<string[]> {
    if (!this.store.keys) return (await this.#scan(prefix)).map(e => e.key)
    const out = new Set(await this.store.keys(prefix))
    for (const [key, value] of this.#tx ?? []) {
      if (!key.startsWith(prefix)) continue
      if (value === null) out.delete(key)
      else out.add(key)
    }
    return [...out].sort()
  }

  /** What stands first of the log, or null when this service holds none; another build's is refused (`ofThisBuild`). */
  async #meta(logId: string): Promise<OfThisBuild<StoredLogMeta> | null> {
    return ofThisBuild(await this.#get<StoredLogMeta>(LogStoreKeys.meta(logId)))
  }

  /** The log being restored under this id, if one is. */
  async #restoring(logId: string): Promise<OfThisBuild<StoredGenesis> | null> {
    return ofThisBuild(await this.#get<StoredGenesis>(LogStoreKeys.restoring(logId)))
  }

  #saveMeta(log: HostLogState): void {
    const meta: StoredLogMeta = { protocol: CHRONOLOG_PROTOCOL, genesis: genesisBytes(log.genesis), store: log.store, deleted: log.deleted, ...(log.restored ? { restored: true } : {}) }
    this.#put(LogStoreKeys.meta(log.genesis.logId), meta)
  }

  #saveAuthority(log: HostLogState): void {
    log.authorityVersion = this.#putAuthority(log.genesis.logId, this.#storedRegisters.get(log) ?? null, log.authority, log.authorityVersion)
    this.#storedRegisters.set(log, log.authority)
  }

  /** Store the register rows that `registers` has otherwise than `stored` (null: every row). Returns the name of the new state. */
  #putAuthority(logId: string, stored: AuthorityRegisters | null, registers: AuthorityRegisters, before = ''): string {
    const changes = registerRowChanges(stored, registers)
    for (const row of changes) {
      const key = LogStoreKeys.authorityRow(logId, registerRowPath(row))
      if (row.value === undefined) this.#del(key)
      else this.#put(key, row.value)
    }
    const version = bytesToHex(sha256Sync(utf8(encodeLogWire([before, changes.map(row => [registerRowPath(row), row.value ?? null])]))))
    this.#put(LogStoreKeys.auth(logId), { version } satisfies StoredAuthority)
    if (stored?.sources !== registers.sources || stored.groupMembers !== registers.groupMembers) this.#follow(logId, stored, registers)
    return version
  }

  /** Which logs this one goes by, for them. What it goes by now, or somebody who came in by it, may be news already. */
  #follow(logId: string, stored: AuthorityRegisters | null, registers: AuthorityRegisters): void {
    const [had, has] = [stored, registers].map(regs => new Map([...regs?.sources ?? []].map(([name, { record }]) => [name, logOf(record).split('/')[0]!])))
    for (const log of had!.values()) if (![...has!.values()].includes(log)) this.#del(EntryKeys.followers(log) + logId)
    const came = stored === null ? registers.groupMembers.keys() : keysChanged(stored.groupMembers, registers.groupMembers), moved = new Set<string>()
    if (has!.size > 0) for (const key of came) {
      const member = registers.groupMembers.get(key), from = member?.seen === undefined ? null : fromOf(member.group)
      if (from !== null && member !== stored?.groupMembers.get(key)) moved.add(has!.get(from.source)!)
    }
    for (const [name, log] of has!) {
      if (had!.get(name) !== log) { this.#put(EntryKeys.followers(log) + logId, 1); moved.add(log) }
    }
    for (const log of moved) this.#oweNews(log)
  }

  /** The logs whose followers hear of them once this call is over (`tell`). */
  readonly #telling = new Set<string>()
  #oweNews(logId: string): void {
    this.#put(EntryKeys.newsOwed + logId, 1)
    this.#telling.add(logId)
  }

  /** A vote on the authority came: the root it signs is its signer's latest. */
  async #rightsSigned(logId: string, { entry, copy }: StoredLogEntry): Promise<void> {
    const outer = decodeAnyEntry(entry!), vote = 'sealing' in outer ? null : voteOf({ id: hexToBytes(copy), ...outer }), root = vote?.root ?? null
    if (vote === null || root === null || root.through === null || root.authority !== root.through) return
    const place = EntryKeys.signedRights(logId) + vote.by, had = await this.#get<SignedRights>(place)
    if (had !== null && had.through > root.through && sameStep(had.under, vote.under)) return
    this.#put(place, { copy, under: vote.under, through: root.through, root: root.root } satisfies SignedRights)
    this.#oweNews(logId)
  }

  /** The trees of the authorities that others go by, those asked for last. */
  readonly #trees = new Map<string, AuthorityRoots>()
  #treesOf(logId: string): AuthorityRoots {
    const trees = this.#trees.get(logId) ?? new AuthorityRoots()
    this.#trees.delete(logId)
    this.#trees.set(logId, trees)
    for (const [id, old] of this.#trees) { if (this.#trees.size <= MAX_TREES) break; old.close(); this.#trees.delete(id) }
    return trees
  }

  /** The newest state of a log's authority that enough of its signers signed, and what shows rows of it. */
  async #signedAuthority(log: HostLogState): Promise<{ readonly signed: SignedAuthority; readonly access: ShowRowsAccess } | null> {
    const { logId } = log.genesis, { lists } = signersOf(logId, log.authority), { need, signers } = lists.get(rootsList(lists, AUTHORITY_DOMAIN))!, { step } = log.authority.signers
    const prefix = EntryKeys.signedRights(logId), given = new Map<string, { weight: number; at: SignedRights[] }>()
    for (const { key, value } of await this.#scan(prefix)) {
      const at = decodeRecord<SignedRights>(value), signer = signers[key.slice(prefix.length)]
      if (signer === undefined || signer.since > step.number || !sameStep(at.under, step) || at.through >= signer.until * 60_000) continue
      const one = given.get(`${at.through}/${at.root}`) ?? { weight: 0, at: [] }
      given.set(`${at.through}/${at.root}`, { weight: one.weight + signer.weight, at: [...one.at, at] })
    }
    const last = [...given.values()].filter(g => g.weight >= need).sort((a, b) => b.at[0]!.through - a.at[0]!.through)[0]?.at
    if (last === undefined) return null
    const throughMs = last[0]!.through, registers = this.#registersBeforeInFold(log, await this.#authorityFold(log), throughMs + 1), trees = this.#treesOf(logId)
    // It says of the log what this service doesn't find in it: not all is here, or its signers lie
    if (trees.rootOf(registers) !== last[0]!.root) return null
    const open = async (domain: string, ids: Iterable<string>) => (await Promise.all([...ids].map(id => this.#storedCopy(logId, domain, id)))).flatMap(row => row?.entry === undefined ? [] : [{ entry: row.entry, sealing: null }])
    const votes = (await open(votesDomain(AUTHORITY_DOMAIN), last.map(v => v.copy))).map(showRoot)
    const made = await open(AUTHORITY_DOMAIN, [...log.authority.signerSteps.values()].flatMap(s => [s.ask, ...s.words]))
    const by = [...votes.map(v => v.head.by), ...made.flatMap(({ entry }) => signersIn(readEntry(decodeEntry(entry))))], known = await this.#keysOf(logId, [...new Set(by.map(id => bytesToHex(id) as PrincipalId))])
    return {
      signed: { throughMs, votes, registers },
      access: {
        logId, keyOf: id => known.get((typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId)?.key ?? null,
        states: { reading: () => Promise.reject(new Error('SHOW_STATE: a service shows only the authority')) },
        logGenesis: () => Promise.resolve(log.genesis), registers: () => log.authority, treeOf: regs => trees.treeOf(regs),
        authorityEntries: ids => open(AUTHORITY_DOMAIN, ids),
      },
    }
  }

  /**
   * Tell the logs here that go by this one what its signed authority says of people who are in them: who lost a right, or has it for longer
   * (docs/SHOWN.md §4). Devices that have both logs do the same where they lie with different services. Returns how many entries that made.
   */
  async tell(logId: string): Promise<number> {
    const prefix = EntryKeys.followers(logId), followers = (await this.#run(async () => {
      this.#del(EntryKeys.newsOwed + logId)
      return this.#keys(prefix)
    })).map(key => key.slice(prefix.length))
    let told = 0
    // A call for each: nobody waits for all of them
    for (const follower of followers) told += await this.#run(async () => {
      const [log, page] = [await this.#findLog(logId), await this.#findLog(follower)], from = log === null || page === null ? null : await this.#signedAuthority(log)
      if (page === null) this.#del(prefix + follower)
      if (from === null || page === null) return 0
      const news = await newsBetween(page.authority, from.access, from.signed)
      for (const [i, { says, shown }] of news.entries()) {
        const { entry, keys } = createAuthorityEntry({ logId: follower, author: this.identity, authorTimeMs: Math.max(this.#now(), page.authority.timeMs) + i, assertions: says, shown })
        const res = await this.#submitAuthorityEntry(follower, { entry, keys })
        if (!res.ok) { perfCount(`service.news.refused.${res.code}`); return i }
      }
      return news.length
    })
    return told
  }

  /** Registers each cached log's store rows hold (a log stored before this call writes only rows that changed). */
  readonly #storedRegisters = new WeakMap<HostLogState, AuthorityRegisters>()

  /** The registers a log's store rows hold. */
  async #readRegisterRows(logId: string): Promise<AuthorityRegisters> {
    const prefix = LogStoreKeys.authorityRows(logId)
    return registersFromRows((await this.#scan(prefix)).map(e => registerRowAt(e.key.slice(prefix.length), decodeRecord(e.value))))
  }

  readonly #appended = new Set<string>()
  /**
   * Per log, what its next notice names (`LogChangeNotice`): the tags of the entries stored since the
   * last one, public ones apart from the others (by domain), each part `null` once more than
   * `NOTICE_MAX_ENTRIES` or after a restore (a listener then syncs), and whether lockboxes or
   * votes or certificates were stored.
   */
  readonly #announced = new Map<string, Announced>()

  #announce(logId: string): Announced {
    let a = this.#announced.get(logId)
    if (a === undefined) this.#announced.set(logId, a = { entries: [], sealed: new Map(), sealedCount: 0, lockboxes: false, votes: false })
    return a
  }

  /**
   * Tell a host's pushed listeners (`signalListener`) that these logs hold new facts, votes or
   * key lockboxes (and run this service's duty as a voter for them): a `$log`
   * signal from the service, which no participant can send (their topics start with a letter or
   * digit). It is not kept in the ring, so it never displaces participants' signals; a listener
   * that misses one syncs when its stream reconnects. It carries a fresh mark: the ring's cursor
   * does not move for it, so a public pull names the mark
   * to get a page made after the notice from a cache in front of the service.
   */
  #noticeAppended(): void {
    if (this.#appended.size === 0) return
    const logs = [...this.#appended]
    this.#appended.clear()
    for (const logId of logs) this.#scheduleVote(logId, 0)
    this.#tellSoon()
    if (this.signalListener === null && this.#watchers.size === 0) {
      for (const logId of logs) this.#announced.delete(logId)
      return
    }
    for (const logId of logs) {
      const ring = this.#ring(logId)
      const log = this.#logs.get(logId)
      const announced = this.#announced.get(logId)
      this.#announced.delete(logId)
      const payload: LogChangeNotice | null = log === undefined ? null : {
        mark: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(12))),
        // Statements are named by a flag alone: a linked member that took none since syncs for them
        entries: announced === undefined ? [] : announced.entries,
        ...(announced === undefined || (announced.sealed !== null && announced.sealed.size === 0) ? {} : { sealed: announced.sealed === null ? null : [...announced.sealed] }),
        ...(announced?.lockboxes === true ? { lockboxes: true } : {}),
        ...(announced?.votes === true ? { votes: true } : {}),
      }
      const batch = announced?.publicBatch
      let liveBatch: RelayedSignal['publicBatch']
      if (batch && batch.entries.length === announced?.entries?.length) {
        const remaining = Math.min(NOTICE_RESULT_BYTES, Math.max(0, 48 * 1024 - batch.bytes))
        let results: ResultNode[] = []
        if (remaining > 0) {
          if (announced.inlineNodes !== undefined && announced.inlineNodes.size > 0) {
            results = packResultsFromNodes(batch.said, announced.inlineNodes, remaining, NOTICE_RESULT_COUNT)
          }
          if (results.length === 0) {
            results = packResults(this.#cas, batch.said, remaining, { maxNodes: NOTICE_RESULT_COUNT })
          }
        }
        liveBatch = { domain: batch.domain, entries: batch.entries, ...(results.length > 0 ? { results } : {}) }
      }
      this.#emitSignal(logId, {
        seq: ring.seq, from: this.identity.id, to: null, topic: LOG_CHANGED_SIGNAL, payload, sentAtMs: this.#now(),
        ...(liveBatch !== undefined ? { publicBatch: liveBatch } : {}),
      })
    }
  }

  /** A log, loaded from the store on first use. */
  async #getLog(logId: string): Promise<HostLogState> {
    const log = await this.#findLog(logId)
    if (log === null) throw new Error(`LOG_NOT_FOUND:${logId}`)
    return log
  }

  async #findLog(logId: string): Promise<HostLogState | null> {
    this.#touched.add(logId)
    const log = this.#logs.get(logId) ?? (await this.#load(logId))
    if (log === null || log.deleted) return null
    if (log.authorityEvalFor !== log.authority) {
      log.authorityEval = evaluateAuthority(authorityGenesisOf(log.genesis), log.authority)
      log.authorityEvalFor = log.authority
    }
    return log
  }

  #cacheAuthority(logId: string, version: string, registers: AuthorityRegisters, authorityEval: ReferenceResult): void {
    const cache = this.#authorityCache
    if (cache === null || !version) return
    const key = `${logId}:${version}`
    cache.entries.delete(key)
    cache.entries.set(key, { registers, authorityEval })
    while (cache.entries.size > cache.maxEntries) {
      const oldest = cache.entries.keys().next().value
      if (oldest === undefined) break
      cache.entries.delete(oldest)
    }
  }

  async #load(logId: string): Promise<HostLogState | null> {
    let meta: OfThisBuild<StoredLogMeta> | null
    let auth: StoredAuthority | null
    let ingress: HostLogState['ingressEvents'] | null
    let authority: AuthorityRegisters
    let authorityEval: ReferenceResult
    let cachedFold: AuthorityFold | null = null
    if (this.#authorityCache !== null) {
      const [loadedMeta, loadedAuth, loadedIngress] = await readTogether(
        this.#meta(logId),
        this.#get<StoredAuthority>(LogStoreKeys.auth(logId)),
        this.#get<HostLogState['ingressEvents']>(LogStoreKeys.ingress(logId)),
      )
      meta = loadedMeta
      if (meta === null || meta.deleted) return null
      auth = loadedAuth
      ingress = loadedIngress
      if (auth === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}`)
      const cacheKey = `${logId}:${auth.version}`
      const hit = this.#authorityCache.entries.get(cacheKey)
      if (hit !== undefined) {
        this.#authorityCache.entries.delete(cacheKey)
        this.#authorityCache.entries.set(cacheKey, hit)
        authority = hit.registers
        authorityEval = hit.authorityEval
        if (hit.fold !== undefined) {
          cachedFold = { times: hit.fold.times, registers: hit.fold.registers, latestTimeMs: hit.fold.latestTimeMs, signers: new Map() }
        }
      } else {
        authority = await this.#readRegisterRows(logId)
        authorityEval = evaluateAuthority(authorityGenesisOf(meta.genesis), authority)
        this.#cacheAuthority(logId, auth.version, authority, authorityEval)
      }
    } else {
      meta = await this.#meta(logId)
      // A deleted log keeps only its meta record: it is not found until restored (`beginRestore`)
      if (meta === null || meta.deleted) return null
      const [loadedAuth, loadedIngress, loadedRegisters] = await readTogether(
        this.#get<StoredAuthority>(LogStoreKeys.auth(logId)),
        this.#get<HostLogState['ingressEvents']>(LogStoreKeys.ingress(logId)),
        this.#readRegisterRows(logId),
      )
      auth = loadedAuth
      ingress = loadedIngress
      authority = loadedRegisters
      if (auth === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}`)
      authorityEval = evaluateAuthority(authorityGenesisOf(meta.genesis), authority)
    }
    const genesis = meta.genesis
    const log: HostLogState = {
      genesis,
      store: meta.store,
      authority,
      // The evaluation the latest authority statement settled, at its time
      authorityEval,
      authorityEvalFor: authority,
      fold: cachedFold,
      authorityVersion: auth.version,
      ingressEvents: ingress ?? [],
      deleted: meta.deleted,
      restored: meta.restored === true,
    }
    this.#storedRegisters.set(log, authority)
    this.#touched.add(logId)
    this.#logs.set(logId, log)
    // A service that comes up again still owes what it owed: nobody has to write first
    this.#scheduleVote(logId, 0)
    return log
  }

  /** A domain's Negentropy index, read and written within the call in progress. */
  #negentropy(logId: string, domain: string): NegentropyIndex {
    return new NegentropyIndex({ get: key => this.#get(key), put: (key, value) => this.#put(key, value) }, LogStoreKeys.negentropy(logId, domain))
  }

  async #putLockbox(log: HostLogState, lb: GroupLockbox): Promise<void> {
    const logId = log.genesis.logId
    // A secret that the person's seat no longer names opens nothing any more
    if (isSeatGroup(lb.group)) for (const old of await this.#keptFor(log, lb.recipientHex)) if (isSeatGroup(old.group) && !this.#inForce(log.authority, old)) {
      this.#del(LogStoreKeys.lockbox(logId, old.group, old.epoch, old.recipientHex))
      this.#del(LogStoreKeys.recipientLockbox(logId, old.recipientHex, old.group, old.epoch))
    }
    this.#put(LogStoreKeys.lockbox(logId, lb.group, lb.epoch, lb.recipientHex), lb)
    this.#put(LogStoreKeys.recipientLockbox(logId, lb.recipientHex, lb.group, lb.epoch), lb)
  }

  // --- Opening a log ---

  /** Same flow rule as every other participant — no `blindHostMode` flag anywhere. */
  canReadLabel(label: FactLabel): boolean {
    return flowRulePermitsRead('public', label) && this.heldLabels.has(label)
  }

  /**
   * The service clock (a hint: nothing is judged by it), the key it votes with when a log's
   * settlement policy names it (`notaryPolicy(voterId)`), and the key it signs guest join
   * attestations with (a log's default `trustedIssuers`).
   */
  info(): LogServiceInfo & { readonly voterId: string; readonly issuerPublicKeyHex: string } {
    return { nowMs: this.#now(), voterId: this.identity.id, issuerPublicKeyHex: this.identity.publicKeyHex }
  }

  /**
   * Open a log from a genesis the creator built (`createLog`): its id must hash the genesis, its
   * settlement policies must be well formed (any policy: the service need not be named in it), and
   * it must not be dated ahead of the service clock. Its first entries are checked and stored with
   * it as `submitTogether` does, or the log is not opened.
   */
  openLog(params: OpenLogParams): Promise<DomainLogGenesis> {
    return this.#run(() => this.#openLog(params))
  }

  async #openLog(params: OpenLogParams): Promise<DomainLogGenesis> {
    const genesis = asRead(params.genesis)
    // Every domain record valid (lane, finality, privacy, fuel), names distinct, a standard rule set
    assertGenesisRecords(genesis, AUTHORITY_DOMAIN)
    assertForkBaseBeforeGenesis(genesis)
    // A genesis may be built long before it is opened (offline, or a retried upload): its age
    // grants nothing, since the creator's facts are judged at their author times.
    // Only a genesis dated ahead of this clock is refused, so the log's clock never starts there.
    if (!Number.isSafeInteger(genesis.createdAtMs) || genesis.createdAtMs < 0 || genesis.createdAtMs > this.#now() + REQUEST_FRESHNESS_MS) {
      throw new Error('GENESIS_FROM_FUTURE: the genesis is dated ahead of the service clock')
    }
    if (
      this.#logs.has(genesis.logId) ||
      (await this.#getBytes(LogStoreKeys.meta(genesis.logId))) !== null ||
      (await this.#getBytes(LogStoreKeys.restoring(genesis.logId))) !== null
    ) {
      throw new Error('LOG_EXISTS: a log with this genesis is already open or being restored')
    }
    const window = genesis.ingressRateLimit?.windowMs
    if (window !== undefined && (!Number.isSafeInteger(window) || window <= 0)) {
      throw new Error('INGRESS_WINDOW_INVALID: windowMs must be a positive integer')
    }
    const names = genesis.domains.map(d => d.domain)
    if (new Set(names).size !== names.length || names.includes(AUTHORITY_DOMAIN)) {
      throw new Error('GENESIS_DOMAINS_INVALID')
    }
    const logId = genesis.logId

    const registers = AuthorityRegisters.initial(authorityGenesisOf(genesis))
    const initialEval = evaluateAuthority(authorityGenesisOf(genesis), registers)
    const log: HostLogState = {
      genesis, store: newStoreName(), authority: registers, authorityEval: initialEval, authorityEvalFor: registers, fold: null,
      authorityVersion: '', ingressEvents: [], deleted: false, restored: false,
    }
    this.#touched.add(logId)
    this.#logs.set(logId, log)
    this.#saveMeta(log)
    this.#saveAuthority(log)
    await this.#nameContent(logId, contentNamer.genesis, contentResourceHashes([genesis]))
    await this.#submitTogether(logId, params)
    return genesis
  }

  // --- Groups and lockboxes ---

  /**
   * Whether a kept lockbox still holds the key the log names for its epoch. Two devices may start an
   * epoch at once: the entry that was signed first counts, also when the service took the other one
   * first, and with it the lockboxes of the other key. Those fill no slot and are given to nobody.
   * Of a person's own secrets, those count that their seat names.
   */
  #inForce(registers: AuthorityRegisters, lb: GroupLockbox): boolean {
    return isSeatGroup(lb.group) ? seatNames(registers, lb) : registers.groups.get(lb.group)?.commitments.get(lb.epoch) === lb.keyCommitment
  }

  /**
   * Check lockboxes against their epochs' on-log key commitments: one that names an unknown epoch
   * or another key fails the whole batch. A slot (group, epoch, recipient) is written once for a
   * key: a lockbox for a slot already filled (`#inForce`), or filled earlier in the same batch, is
   * answered as present and the box already kept stays (two devices delivering the same key at once
   * both succeed).
   * `fresh` are the lockboxes to keep; `present` the batch indexes of slots already filled.
   */
  async #checkLockboxes(
    log: HostLogState,
    registers: AuthorityRegisters,
    lockboxes: readonly GroupLockbox[],
    senderHex: string,
  ): Promise<
    | { readonly ok: true; readonly fresh: readonly GroupLockbox[]; readonly present: readonly number[] }
    | { readonly ok: false; readonly reason: string }
  > {
    const fresh: GroupLockbox[] = []
    const present: number[] = []
    const slots = new Set<string>()
    for (const [i, lb] of lockboxes.entries()) {
      if (isSeatGroup(lb.group)) {
        const reason = seatBoxProblem(registers, senderHex, lb)
        if (reason !== null) return { ok: false, reason }
      } else {
        // Slots are filled once: nobody else takes them from a circle
        if (isCircle(lb.group) && !inCircle(registers, lb.group, senderHex)) return { ok: false, reason: 'LOCKBOX_UNAUTHORIZED_RECIPIENT' }
        const commitment = registers.groups.get(lb.group)?.commitments.get(lb.epoch)
        if (commitment === undefined) return { ok: false, reason: `LOCKBOX_EPOCH_UNKNOWN:${lb.group}@${lb.epoch}` }
        if (commitment !== lb.keyCommitment) return { ok: false, reason: `LOCKBOX_COMMITMENT_MISMATCH:${lb.group}@${lb.epoch}` }
      }
      const slot = LogStoreKeys.lockbox(log.genesis.logId, lb.group, lb.epoch, lb.recipientHex)
      const kept = slots.has(slot) ? lb : await this.#get<GroupLockbox>(slot)
      if (kept !== null && this.#inForce(registers, kept)) {
        present.push(i)
        continue
      }
      slots.add(slot)
      fresh.push(lb)
    }
    return { ok: true, fresh, present }
  }

  /** What requests to this service in process are made out to: its key's short name. Over a network it is its web origin (`LogServiceOptions.origins`). */
  get address(): string { return deviceSubjectOf(this.identity.id) }

  /** Why `req` is not this `action` on this log, made for this service and signed by who it names; null when it is. Whether it is fresh and its signer may, the log says. */
  #requestProblem(req: SignedHostRequest, action: HostRequestAction, logId: string): 'REQUEST_MISMATCH' | 'REQUEST_ELSEWHERE' | 'REQUEST_SIGNATURE_INVALID' | null {
    if (req.action !== action || req.logId !== logId) return 'REQUEST_MISMATCH'
    if (typeof req.to !== 'string' || (req.to !== this.address && !this.#isOrigin(req.to))) return 'REQUEST_ELSEWHERE'
    return verifyHostRequestSignature(req) ? null : 'REQUEST_SIGNATURE_INVALID'
  }

  /**
   * Check a signed service request: signature, service, log, action, issued within `REQUEST_FRESHNESS_MS` of
   * the service clock, and the signer's capability (`need === null` skips that check). One that changes something counts
   * once: its nonce is kept, also over a restart. One that only reads may come again while it is fresh.
   */
  async #checkRequest(log: HostLogState, req: SignedHostRequest, action: HostRequestAction, need: string | null): Promise<{ readonly ok: true; readonly signerHex: PrincipalId } | { readonly ok: false; readonly reason: string }> {
    const problem = this.#requestProblem(req, action, log.genesis.logId)
    return problem === null ? this.#takeRequest(log, req, need) : { ok: false, reason: problem }
  }

  /** The part of `#checkRequest` that needs the log: who asks, and whether they may. */
  async #takeRequest(log: HostLogState, req: SignedHostRequest, need: string | null): Promise<{ readonly ok: true; readonly signerHex: PrincipalId } | { readonly ok: false; readonly reason: string }> {
    const signerHex = idOf(req.signer), once = READS[req.action] ? null : `request:${log.genesis.logId}:${signerHex}:${req.nonce}`
    if (this.#isSuspended(log, signerHex)) return { ok: false, reason: 'PRINCIPAL_SUSPENDED' }
    const refused = await this.#checkFresh(req.issuedAtMs, once)
    if (refused !== null) return { ok: false, reason: refused }
    if (need !== null && !this.#allows(log, signerHex, need, log.genesis.logId)) {
      return { ok: false, reason: `REQUEST_UNAUTHORIZED:${need}` }
    }
    if (once !== null) this.#useNonce(once, req.issuedAtMs)
    // Whoever writes only under a pseudonym never hands its key in with an entry, and those who read the entry ask for it here
    if (need !== null) await this.#keepKey(log.genesis.logId, req.signer, null)
    return { ok: true, signerHex }
  }

  /** Whether the host suspended the account `principalHex` acts for on this log. */
  #isSuspended({ genesis, authority }: Pick<HostLogState, 'genesis' | 'authority'>, principalHex: PrincipalId): boolean {
    if (this.#suspendedAccount === null) return false
    // With somebody goes what works for them: their limited keys, and the jobs they answer for
    const account = authority.accounts.get(principalHex), person = workerOf(authority, principalHex)?.person
    return [account, person].some(who => who !== undefined && this.#suspendedAccount!(genesis.logId, who))
  }

  /**
   * Why nothing signed like this is taken, or null: a signature is wrong, or somebody who signed acts for an account the host
   * suspended. Every entry comes through here, votes and those of the authority included, as every request comes through `#takeRequest`.
   */
  #refusedSigners(log: HostLogState, { outer, said }: ReadEntry, holds: () => boolean): { readonly ok: false; readonly code: 'INVALID_SIGNATURE' | 'PRINCIPAL_SUSPENDED'; readonly reason: string } | null {
    if (!holds()) return { ok: false, code: 'INVALID_SIGNATURE', reason: SIGNATURE_WRONG }
    const by = (said === null ? [outer.entry.head.by] : signersIn(said)).map(id => bytesToHex(id) as PrincipalId).find(id => this.#isSuspended(log, id))
    return by === undefined ? null : suspended(by)
  }

  /** Why a request issued then is refused: too old or too new by this clock, whose time it is told, or, where it counts `once`, here before. */
  async #checkFresh(issuedAtMs: number, once: string | null): Promise<string | null> {
    const now = this.#now()
    if (!Number.isFinite(issuedAtMs) || Math.abs(now - issuedAtMs) > REQUEST_FRESHNESS_MS) return `REQUEST_STALE:${now}`
    if (once === null) return null
    let removed = 0
    for await (const e of this.store.iteratePrefix('nonce-expiry/', { before: LogStoreKeys.nonceExpiry(now, ''), limit: 64 })) {
      const staleAt = Number(e.key.slice('nonce-expiry/'.length, 'nonce-expiry/'.length + 15))
      if (staleAt >= now) break
      this.#del(e.key)
      this.#del(`nonce/${e.key.slice('nonce-expiry/'.length + 16)}`)
      if (++removed >= 64) break
    }
    const staleAt = await this.#get<number>(LogStoreKeys.nonce(once))
    if (staleAt === null) return null
    if (staleAt >= now) return 'REQUEST_REPLAYED'
    // If the bounded sweep did not reach this key, retire its old expiry before reusing it.
    this.#del(LogStoreKeys.nonceExpiry(staleAt, once))
    return null
  }

  #useNonce(nonceKey: string, issuedAtMs: number): void {
    const staleAt = issuedAtMs + REQUEST_FRESHNESS_MS
    this.#put(LogStoreKeys.nonce(nonceKey), staleAt)
    this.#put(LogStoreKeys.nonceExpiry(staleAt, nonceKey), 1)
  }

  /**
   * Store lockboxes uploaded by a reader of the log (signed `store_lockboxes` request). Each must
   * carry its epoch's on-log key commitment; pre-sealed boxes for future devices are allowed. A
   * slot is written once: `present` lists the indexes of lockboxes whose slot was already filled,
   * which keeps its first box. That is success, not a conflict: the recipient holds the epoch's key.
   */
  storeLockboxes(
    logId: string,
    request: SignedHostRequest<{ readonly lockboxes: readonly GroupLockbox[] }>,
  ): Promise<{ readonly ok: true; readonly present: readonly number[] } | { readonly ok: false; readonly reason: string }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'store_lockboxes', 'read')
      if (!checked.ok) return checked
      const lockboxes = request.body.lockboxes
      const canDistribute =
        this.#allows(log, checked.signerHex, 'admit', logId) ||
        this.#allows(log, checked.signerHex, 'courier', logId)
      for (const lb of lockboxes) {
        if (!isPrincipalId(lb?.recipientHex)) {
          return { ok: false, reason: 'LOCKBOX_RECIPIENT_INVALID' }
        }
        // A person's secrets go to their own devices, whatever they may do on the page (`seatBoxProblem`), and what works for them gets its keys from them
        if (!canDistribute && lb.recipientHex !== checked.signerHex && !worksForPersonOf(log.authority, lb.recipientHex, checked.signerHex) && !isSeatGroup(lb.group) && !isCircle(lb.group)) {
          return { ok: false, reason: 'LOCKBOX_UNAUTHORIZED_RECIPIENT' }
        }
      }
      const boxes = await this.#checkLockboxes(log, log.authority, lockboxes, checked.signerHex)
      if (!boxes.ok) return boxes
      for (const lb of boxes.fresh) await this.#putLockbox(log, lb)
      // A member waiting for its key hears of it as of a new fact (it has no timer while pushed)
      if (boxes.fresh.length > 0) {
        this.#appended.add(logId)
        this.#announce(logId).lockboxes = true
      }
      return { ok: true as const, present: boxes.present }
    })
  }

  /**
   * A recipient's sealed lockbox for a group epoch, asked by the recipient or a key courier (`deliver_keys`): it opens only for
   * its recipient, but whether there is one says who is in a group.
   */
  fetchLockbox(logId: string, request: SignedHostRequest<{ readonly group: string; readonly epoch: number; readonly recipientHex: string }>): Promise<GroupLockbox | null> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'fetch_lockbox', null)
      if (!checked.ok) throw new Error(checked.reason)
      const { group, epoch, recipientHex } = request.body
      if (checked.signerHex !== recipientHex && !this.#allows(log, checked.signerHex, 'courier', logId)) {
        throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only the recipient or a key courier')
      }
      const kept = await this.#get<GroupLockbox>(LogStoreKeys.lockbox(logId, group, epoch, recipientHex))
      return kept !== null && this.#inForce(log.authority, kept) ? kept : null
    })
  }

  /**
   * Every lockbox sealed to `recipientHex` (one request, however many groups and epochs), asked by
   * the recipient (or a device holding its private keys, as a keyring) or a key courier.
   */
  listLockboxes(logId: string, request: SignedHostRequest<{ readonly recipientHex: string }>): Promise<readonly GroupLockbox[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'list_lockboxes', null)
      if (!checked.ok) throw new Error(checked.reason)
      const recipientHex = request.body?.recipientHex
      if (!isPrincipalId(recipientHex)) throw new Error('LOCKBOX_RECIPIENT_INVALID')
      if (checked.signerHex !== recipientHex && !this.#allows(log, checked.signerHex, 'courier', logId)) {
        throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only the recipient or a key courier')
      }
      return this.#lockboxesFor(log, recipientHex)
    })
  }

  /**
   * Which recipients already hold a lockbox for each group epoch asked about: what a device that
   * delivers keys (`admit`, `deliver_keys`; for a circle, a member; for what works for somebody, their devices) checks before sealing, in one request for up to
   * `MAX_LOCKBOX_PRESENCE` recipients (by the ids of their keys).
   * Returns, for each epoch asked about, those that hold one.
   */
  lockboxPresence(
    logId: string,
    request: SignedHostRequest<{ readonly epochs: readonly { readonly group: string; readonly epoch: number; readonly recipients: readonly string[] }[] }>,
  ): Promise<readonly (readonly string[])[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'lockbox_presence', null)
      if (!checked.ok) throw new Error(checked.reason)
      const courier = ['admit', 'courier'].some(a => this.#allows(log, checked.signerHex, a, logId))
      const epochs: readonly unknown[] = Array.isArray(request.body?.epochs) ? request.body.epochs : []
      const asked = epochs.map(e => {
        const { group, epoch, recipients } = (e ?? {}) as { group?: unknown; epoch?: unknown; recipients?: unknown }
        if (typeof group !== 'string' || typeof epoch !== 'number' || !Number.isSafeInteger(epoch) || !Array.isArray(recipients)) {
          throw new Error('LOCKBOX_PRESENCE_INVALID')
        }
        const theirs = () => recipients.every(r => isPrincipalId(r) && worksForPersonOf(log.authority, r, checked.signerHex))
        if (!(isCircle(group) ? inCircle(log.authority, group, checked.signerHex) : courier || theirs())) throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only a device that delivers keys')
        return { group, epoch, recipients: recipients as readonly unknown[] }
      })
      if (asked.reduce((n, e) => n + e.recipients.length, 0) > MAX_LOCKBOX_PRESENCE) {
        throw new Error(`LOCKBOX_PRESENCE_INVALID: at most ${MAX_LOCKBOX_PRESENCE} recipients`)
      }
      const held: string[][] = []
      for (const { group, epoch, recipients } of asked) {
        // One scan of the epoch's lockboxes, whatever the number of recipients asked about
        const prefix = LogStoreKeys.lockbox(logId, group, epoch, '')
        const present = new Set((await this.#scan(prefix)).filter(e => this.#inForce(log.authority, decodeRecord<GroupLockbox>(e.value))).map(e => e.key.slice(prefix.length)))
        held.push(recipients.filter((r): r is string => typeof r === 'string' && present.has(r)))
      }
      return held
    })
  }

  /**
   * What the log holds of the key that asks (`standingOf`): all that a key which does not read a private log hears of its rights.
   * A key that was removed gets the rights' entries since `sinceMs` up to its removal. It was entitled to those, and with them its
   * device sees for itself that it was removed.
   */
  standing(logId: string, request: SignedHostRequest<{ readonly sinceMs?: number }>): Promise<LogStanding & { readonly nowMs: number; readonly removal: readonly StoredLogEntry[]; readonly keys: readonly WholeKey[] }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'standing', null)
      if (!checked.ok) throw new Error(checked.reason)
      const standing = this.#standingOf(log, checked.signerHex)
      const removal = standing.removed && !standing.reads ? await this.#removalOf(log, checked.signerHex, request.body.sinceMs ?? 0) : []
      return { ...standing, nowMs: this.#now(), removal, keys: await this.#keysBesides(log, [{ after: undefined, rows: removal }]) }
    })
  }

  #standingOf(log: HostLogState, principalHex: PrincipalId): LogStanding {
    const standing = standingOf(authorityGenesisOf(log.genesis), log.authority, principalHex, this.#now())
    return { ...standing, reads: standing.reads || isOpen(log.genesis), ...(log.restored ? { restored: log.store } : {}) }
  }

  /** The rights' entries dated from `sinceMs` through the fact that removed `principalHex`, the last page of them, where it read them until then. */
  async #removalOf(log: HostLogState, principalHex: PrincipalId, sinceMs: number): Promise<StoredLogEntry[]> {
    const { times, registers } = await this.#authorityFold(log)
    let at = registers.length
    while (at > 0 && registers[at - 1]!.revoked.has(principalHex)) at -= 1
    if (at === registers.length) return []
    const genesis = authorityGenesisOf(log.genesis), before = at === 0 ? AuthorityRegisters.initial(genesis) : registers[at - 1]!, removedAtMs = times[at]!
    if (!capable(genesis, before, principalHex, 'read', PAGE, removedAtMs)) return []
    return (await this.#scan(EntryKeys.entries(log.genesis.logId, AUTHORITY_DOMAIN))).map(e => decodeRecord<StoredLogEntry>(e.value))
      .filter(e => e.at >= sinceMs && e.at <= removedAtMs).sort((a, b) => a.at - b.at).slice(0, PULL_PAGE_ENTRIES)
  }

  // --- Authority ---

  async submitAuthorityEntry(
    logId: string,
    given: GivenEntry,
    options?: {
      /** Lockboxes of epochs the entry starts or lists; kept only if the entry settles, and it settles only if they are all kept. */
      readonly lockboxes?: readonly GroupLockbox[]
      /** Entry and statement cursors for an optional authority pull in the same round trip. */
      readonly catchUp?: { readonly entries: string; readonly votes: string } & LogReader
    },
  ): Promise<AuthorityFactResult> {
    const result = await this.#run(() => this.#submitAuthorityEntry(logId, given, options))
    const cursor = options?.catchUp
    if (!result.ok || typeof cursor?.entries !== 'string' || typeof cursor.votes !== 'string') return result
    // Pull through the ordinary reader after the write commits. The pull is an optional shortcut:
    // a failure reading the page cannot undo the write or hide its accepted receipt.
    const authorityPage = await this.pullAfter(logId, AUTHORITY_DOMAIN, cursor.entries, { votesAfter: cursor.votes, have: [result.entry.copy], ...(cursor.reader !== undefined ? { reader: cursor.reader } : {}) }).catch(() => undefined)
    return authorityPage === undefined ? result : { ...result, authorityPage }
  }

  /** The keys of logs' signers as they were read, stored or heard a moment ago, by their place in the store. The oldest go. */
  readonly #knownKeys = new Map<string, KnownKey>()
  /** Those the running call stores: they go if it fails. */
  readonly #keysPut = new Set<string>()

  #rememberKey(place: string, key: KnownKey): void {
    this.#knownKeys.delete(place)
    if (this.#knownKeys.size >= KEYS_REMEMBERED) this.#knownKeys.delete(this.#knownKeys.keys().next().value!)
    this.#knownKeys.set(place, key)
  }

  /** The keys of `ids` that this log has: of whoever signed something in it, asked something of it that takes a right, or created it. */
  async #keysOf(logId: string, ids: readonly PrincipalId[]): Promise<Map<PrincipalId, KnownKey>> {
    const out = new Map<PrincipalId, KnownKey>(), missing: PrincipalId[] = []
    for (const id of ids) { const known = this.#knownKeys.get(LogStoreKeys.key(logId, id)); if (known === undefined) missing.push(id); else out.set(id, known) }
    const found = missing.length === 0 ? [] : await this.#getMany<StoredKey>(missing.map(id => LogStoreKeys.key(logId, id)))
    for (const [i, id] of missing.entries()) {
      const place = LogStoreKeys.key(logId, id), row = found[i] ?? null
      if (row === null) continue
      const known = { key: row[1], first: row[2], stored: true }
      out.set(id, known)
      // One that is being stored counts once it is
      if (this.#tx?.has(place) !== true && !this.#knownKeys.has(place)) this.#rememberKey(place, known)
    }
    return out
  }

  /** Keep a key with the log: others name it by its id, and ask for it here (`keys`). `first`: where what it signed was stored, null for a request. Returns whether that was its first. */
  async #keepKey(logId: string, key: Uint8Array, first: string | null): Promise<boolean> {
    const id = idOf(key), known = (await this.#keysOf(logId, [id])).get(id)
    if (known?.stored === true && (known.first !== null || first === null)) return false
    const place = LogStoreKeys.key(logId, id)
    this.#put(place, [KEY_SCHEME, key, first] satisfies StoredKey)
    this.#keysPut.add(place)
    this.#rememberKey(place, { key, first, stored: true })
    return first !== null
  }

  /**
   * The keys of `ids` that are here, for whoever may read who is on the log. The asker hashes each one against the id it asked
   * for (`LogKeys.takeAnswer`), so a wrong answer is as good as none.
   */
  async keys(logId: string, ids: readonly string[], options?: LogReader): Promise<readonly WholeKey[]> {
    return this.#run(async () => {
      if (!Array.isArray(ids) || ids.length > MAX_KEYS_ASKED || !ids.every(isPrincipalId)) throw new Error('KEYS_INVALID')
      await this.#checkDomainRead(await this.#getLog(logId), AUTHORITY_DOMAIN, options?.reader)
      return [...(await this.#keysOf(logId, ids)).values()].map(({ key }) => [KEY_SCHEME, key])
    })
  }

  /** Store an entry at the next storage position, indexed by its copy, its id and its date, with the keys of those who signed it. */
  async #storeEntry(logId: string, { row: entry, said, keys }: NewEntry, maxFutureSkewMs: number): Promise<StoredLogEntry> {
    const { domain, id, copy } = entry, seq = await this.#nextSeq()
    const key = EntryKeys.entries(logId, domain) + logTimeKey(seq)
    this.#put(key, entry)
    this.#put(LogStoreKeys.fact(logId, domain, copy), key)
    // One entry can be sealed more than once: its copies are found by its id too
    if (copy !== id) this.#put(LogStoreKeys.fact(logId, domain, `${id}/${copy}`), key)
    // Whoever read the log up to here has the others
    const fresh: WholeKey[] = []
    for (const whole of keys) if (await this.#keepKey(logId, whole[1], logTimeKey(seq))) fresh.push(whole)
    const content = entry.entry === undefined ? [] : contentOf(entry)
    if (content.length > 0) await this.#nameContent(logId, contentNamer.entry(copy), content)
    await this.#negentropy(logId, domain).insert({ timestamp: entry.at, id: copy })
    // A hidden author time is at most what this clock allows ahead: index it there, so a reader
    // starting after a checkpoint's cut still gets it
    const indexMs = shownAuthorTime(entry) ?? this.#now() + maxFutureSkewMs
    this.#put(EntryKeys.byTime(logId, entry.domain) + logTimeKey(indexMs) + '-' + copy, key)
    if (domain === votesDomain(AUTHORITY_DOMAIN)) await this.#rightsSigned(logId, entry)
    this.#appended.add(logId)
    const announced = this.#announce(logId)
    const tag = noticeTag(logId, domain, copy)
    const genesis = this.#logs.get(logId)?.genesis
    const spec = genesis === undefined ? undefined : genesisRecordOf(genesis, entry.domain)
    if (spec !== undefined && domainLabel(spec) === 'public') {
      // Votes go by their tags alone: what they decide is no part of a write's group.
      // A bounded, complete group only. Never include authority, ciphertext,
      // private domains, or partial groups such as a command without its claim.
      if (votedOn(domain) === null && announced.publicBatch !== null && (this.signalListener !== null || this.#watchers.size > 0)) {
        const batch = announced.publicBatch ??= { domain, entries: [], said: [], bytes: 0 }
        if (said === null || domain === AUTHORITY_DOMAIN || domain !== batch.domain || batch.entries.length >= NOTICE_MAX_ENTRIES ||
          (batch.bytes += fresh.reduce((sum, [, whole]) => sum + whole.length, entry.entry!.length)) > 48 * 1024) announced.publicBatch = null
        else {
          batch.entries.push({ entry: entry.entry!, keys: fresh })
          batch.said.push(said)
        }
      }
      if (announced.entries !== null) {
        if (announced.entries.length < NOTICE_MAX_ENTRIES) announced.entries.push(tag)
        else announced.entries = null
      }
    } else if (announced.sealed !== null) {
      // Only readers of the log hear of these (`noticeForGuest`)
      if (announced.sealedCount < NOTICE_MAX_ENTRIES) {
        const tags = announced.sealed.get(entry.domain)
        if (tags === undefined) announced.sealed.set(entry.domain, [tag])
        else tags.push(tag)
        announced.sealedCount += 1
      } else announced.sealed = null
    }
    return entry
  }

  /**
   * `prunedAt`: the time the entry is indexed by. A hidden author time shows as 0, which a reader
   * would take for one behind whatever checkpoint it started from; the time it was indexed by is no
   * earlier than its own, and behind the checkpoint that let the body go.
   */
  #stripBody(key: string, entry: StoredLogEntry, prunedAt?: number): void {
    const { entry: _entry, ...stub } = entry
    this.#put(key, prunedAt !== undefined ? { ...stub, at: prunedAt, pruned: true } : stub)
  }

  /**
   * Nobody gets the content of these entries of `domain` any more: their bodies go, and with them what
   * only they named and the domain's checkpoints, whose state may hold it. The current one's bundle stays
   * until the next is there. `withdrawn`: no device starts from the current one any more, so what these
   * entries named goes though its state names it too; hidden content stays as long as a state names it.
   * `again`: asked before, so what has nothing left to take is passed over.
   */
  async #forgetEntries(log: HostLogState, domain: string, ids: readonly string[], options: { readonly withdrawn?: boolean; readonly again?: boolean } = {}): Promise<void> {
    const logId = log.genesis.logId
    const roots = new Set<string>()
    let forgot = false
    for (const { key, row: entry } of (await Promise.all(ids.map(id => this.#stored(logId, domain, id)))).flat()) {
      const namer = contentNamer.entry(entry.copy), body = entry.entry !== undefined
      const named = await this.#get<readonly string[]>(LogStoreKeys.contentNames(logId, namer))
      if (options.again === true && !body && named === null) continue
      for (const root of named ?? []) roots.add(root)
      if (body) this.#stripBody(key, entry)
      await this.#nameContent(logId, namer, [])
      forgot = true
    }
    if (!forgot) return
    if (options.withdrawn === true && roots.size > 0) {
      const marks = await this.#getMany<ContentMark>([...roots].map(root => LogStoreKeys.content(logId, root))), namer = contentNamer.state(domain)
      const state = marks.some(mark => mark !== null && mark[1] > 0) ? await this.#get<readonly string[]>(LogStoreKeys.contentNames(logId, namer)) : null
      if (state !== null) await this.#nameContent(logId, namer, await this.#stateWithout(state, roots))
    }
    const current = await this.#get<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
    if (current === null) return
    if (current.picture !== undefined) {
      // It may show what these entries said, and whoever starts from the checkpoint does without
      const { picture: _, ...rest } = current
      this.#put(EntryKeys.checkpoint(logId, domain), rest)
      await this.#nameContent(logId, contentNamer.checkpoint(domain, current.throughMs), rest.bundle?.roots ?? [])
    }
    this.#put(EntryKeys.outdatedCheckpoint(logId, domain), 1)
    await this.#dropCheckpoints(logId, domain, current.throughMs)
  }

  /**
   * What is still to be kept of a state under `names` once nobody may have the content `gone` that its parts lead to: all but the parts that name it and those
   * above them. Other content of the state may have lost its entries already, so the state alone still keeps it. The next state takes over what is left.
   */
  async #stateWithout(names: readonly string[], gone: ReadonlySet<string>): Promise<readonly string[]> {
    const parts = new Map<string, NonNullable<ReturnType<typeof decodeStateNode>> | null>()
    for (const next = [...names]; next.length > 0;) {
      const batch = next.splice(0, CONTENT_DROP_PARALLEL).filter(hash => !parts.has(hash) && parts.set(hash, null) !== undefined)
      const read = await Promise.all(batch.map(hash => this.#cas.getRaw(hash, 'public')))
      for (const [i, hash] of batch.entries()) {
        const encoded = read[i] ?? null, part = encoded === null ? null : decodeStateNode(decodeCasNode(encoded))
        parts.set(hash, part)
        for (const link of part?.links ?? []) next.push(link.hash)
      }
    }
    // From the content up to the top, by who names whom
    const above = new Map<string, string[]>()
    for (const [hash, part] of parts) for (const { hash: below } of part?.links ?? []) above.set(below, [...above.get(below) ?? [], hash])
    const lost = new Set([...parts].flatMap(([hash, part]) => gone.has(hash) || part?.content.some(name => gone.has(name)) === true ? [hash] : []))
    for (const hash of lost) for (const parent of above.get(hash) ?? []) lost.add(parent)
    const kept = new Set<string>(), way = new Set(names)
    for (const hash of way) {
      if (gone.has(hash)) continue
      if (!lost.has(hash)) kept.add(hash)
      else for (const name of [...parts.get(hash)!.links.map(link => link.hash), ...parts.get(hash)!.content]) way.add(name)
    }
    return [...kept]
  }

  /** Drop the bundles of a domain's checkpoints but for the one through `current`. */
  async #dropCheckpoints(logId: string, domain: string, current: number): Promise<void> {
    const all = LogStoreKeys.contentNames(logId, contentNamer.checkpoints(domain))
    for (const key of await this.#keys(all)) {
      const through = Number(key.slice(all.length))
      if (through !== current) await this.#nameContent(logId, contentNamer.checkpoint(domain, through), [])
    }
  }

  /**
   * The entries of `domain` whose content the log hid, once a batch settled them (at a height; 0: once a
   * checkpoint of the time before the order covers them): those hidden since `before`, or at one height.
   */
  async #forgetHidden(log: HostLogState, domain: string, which: AuthorityRegisters | number): Promise<void> {
    const { hidden } = log.authority
    if (hidden.size === 0) return
    const byHeight = new Map<number, string[]>()
    for (const id of factsNamedIn(hidden, domain)) {
      const at = hidden.get(domainFactKey(domain, id))!
      if (typeof which === 'number' ? at === which : !which.hidden.has(domainFactKey(domain, id))) byHeight.set(at, [...byHeight.get(at) ?? [], id])
    }
    const logId = log.genesis.logId, spec = genesisRecordOf(log.genesis, domain), again = typeof which === 'number'
    for (const [at, ids] of byHeight) {
      if (at === 0) {
        const from = log.authority.domainFinality.get(domain)?.find(s => isSequencePolicy(s.verifier.policy))?.from ?? Number.POSITIVE_INFINITY
        const checkpoint = await this.#get<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
        if (checkpoint !== null && checkpoint.throughMs >= from - 1) await this.#forgetEntries(log, domain, ids, { again })
        continue
      }
      const settled = new Set<string>()
      for (const { value } of await this.#scan(`${EntryKeys.certificates(logId, domain)}${logTimeKey(at)}-`)) {
        for (const id of unpackCertificate(logId, domain, decodeRecord<PackedCertificate>(value)).batch.ids) settled.add(id)
      }
      if (settled.size === 0) continue
      // A private batch may name the facts inside the sealed entries, which only members can match
      await this.#forgetEntries(log, domain, spec !== undefined && domainLabel(spec) === 'public' ? ids.filter(id => settled.has(id)) : ids, { again })
    }
  }

  /**
   * Drop replay bodies of a domain's entries dated at or before an earlier checkpoint's final cut
   * (every one of them is decided there) and older than the log's retention, a batch per call.
   * The content they name stays: the state they made may show it.
   */
  async #pruneBehindCheckpoint(log: HostLogState, domain: string, previous: LogCheckpoint): Promise<void> {
    const retention = historyRetentionOf(log.authority)
    if (retention.keep === 'all' || domain === AUTHORITY_DOMAIN) return
    const logId = log.genesis.logId
    // As long as a device goes back by itself when the log changes who orders a domain, it finds here what it needs for that
    const ordered = laneSegments(log.authority.domainFinality.get(domain) ?? []).some(l => l.lane === 'settled-sequence')
    const cutoff = Math.min(previous.throughMs, this.#now() - Math.max(retention.minAgeMs, ordered ? log.authority.signers.waitMs : 0))
    if (cutoff < 0) return
    const scan = this.store.iteratePrefix.bind(this.store)
    let count = 0
    for await (const _ of scan(EntryKeys.entries(logId, domain), {limit: retention.minEntries})) if (++count >= retention.minEntries) break
    if (count < retention.minEntries) return
    const prefix = EntryKeys.byTime(logId, domain)
    const cursor = EntryKeys.pruned(logId, domain)
    const after = await this.#get<string>(cursor)
    const end = prefix + logTimeKey(cutoff) + '-~'
    let last: string | undefined, visited = 0
    for await (const row of scan(prefix, after ? {after} : {})) {
      if (after && row.key <= after) continue
      if (row.key > end) break
      const key = decodeRecord<string>(row.value)
      const entry = await this.#get<StoredLogEntry>(key)
      const body = entry?.entry === undefined ? null : decodeAnyEntry(entry.entry)
      // What the log's family may take over stays
      if (entry && body && ('sealing' in body || body.parts.every(([name]) => name !== 'family'))) this.#stripBody(key, entry, Number(row.key.slice(prefix.length).split('-')[0]))
      last = row.key
      if (++visited === 256) break
    }
    if (last) this.#put(cursor,last)
  }

  /** The copies held of an entry, by its id or by that of one copy, each with where it is stored. */
  async #stored(logId: string, domain: string, name: string): Promise<{ readonly key: string; readonly row: StoredLogEntry }[]> {
    const at = LogStoreKeys.fact(logId, domain, name), one = await this.#get<string>(at), spec = this.#logs.get(logId)?.genesis
    // In a public domain an entry has one copy, and its id is that copy's
    const keys = one !== null ? [one] : spec !== undefined && domainLabel(genesisRecordOf(spec, domain)) === 'public' ? [] : (await this.#scan(`${at}/`)).map(row => decodeRecord<string>(row.value))
    const rows = await this.#getMany<StoredLogEntry>(keys)
    return keys.flatMap((key, i) => { const row = rows[i]; return row == null ? [] : [{ key, row }] })
  }
  async #storedCopy(logId: string, domain: string, copy: string): Promise<StoredLogEntry | null> {
    const key = await this.#get<string>(LogStoreKeys.fact(logId, domain, copy))
    return key === null ? null : this.#get<StoredLogEntry>(key)
  }

  /**
   * The whole keys that an answer brings along, each once: of who signed the rows of `parts` and the roots `shown`. `after`: the asker's cursor for a part. They
   * have everything stored up to there, and with it the keys that came first with that.
   */
  async #keysBesides(log: HostLogState, parts: readonly { readonly after: string | undefined; readonly rows: readonly StoredLogEntry[] }[], shown: readonly ShownEntry[] = []): Promise<WholeKey[]> {
    const wanted = new Map<PrincipalId, string>(shown.map(({ head }) => [bytesToHex(head.by) as PrincipalId, '']))
    for (const { after, rows } of parts) {
      const upTo = readUpTo(log, after)
      for (const by of entrySigners(rows.flatMap(({ entry }) => entry ?? []))) {
        const id = bytesToHex(by) as PrincipalId, had = wanted.get(id)
        if (had === undefined || upTo < had) wanted.set(id, upTo)
      }
    }
    return [...await this.#keysOf(log.genesis.logId, [...wanted.keys()])].flatMap(([id, { key, first }]) => (first === null || first > wanted.get(id)! ? [[KEY_SCHEME, key] as const] : []))
  }

  /** The keys behind the ids in `votes` and `steps`, as far as this log has them. */
  async #keysOfShown(logId: string, shown: readonly ShownEntry[]): Promise<KeyOf> {
    const known = await this.#keysOf(logId, [...new Set(shown.map(({ head }) => bytesToHex(head.by) as PrincipalId))])
    return id => known.get((typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId)?.key ?? null
  }

  /**
   * A log's entries of the authority as stored (any order). Each was checked once, when it was admitted
   * (`#submitAuthorityEntry`, `restoreRecords`): folds take them on the store's word, bound to the
   * id they are stored under (a record whose entry has another id is left out).
   */
  async #authorityEntries(logId: string): Promise<LogEntry[]> {
    const entries = (await this.#scan(EntryKeys.entries(logId, AUTHORITY_DOMAIN))).flatMap(e => {
      const row = decodeRecord<StoredLogEntry>(e.value), entry = row.entry === undefined ? null : readEntry(decodeEntry(row.entry))
      return entry?.id === row.id ? [entry] : []
    })
    // Their hooks compile here, asynchronously, not in the folds that take them
    await prepareAuthorityHooks({ entries })
    return entries
  }

  /** What checks what these entries of the authority show of other logs: with `keys` and those that came with earlier ones (`#storeEntry`). */
  async #checkOfShown(logId: string, entries: readonly LogEntry[], keys: readonly WholeKey[] = []): Promise<ShownCheck | undefined> {
    const showing = entries.filter(bringsSource)
    if (showing.length === 0) return undefined
    const known = await this.#keysOf(logId, [...new Set(showing.flatMap(e => signersIn(e).map(id => bytesToHex(id) as PrincipalId)))])
    const beside = keysBeside(keys)
    return shownCheck(id => beside(id) ?? known.get((typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId)?.key ?? null)
  }

  /** The authored-order fold of a log's authority facts (`evaluateLogAuthority`), at `time` if given, with `more` that aren't stored yet. */
  async #authorityAt(log: Pick<HostLogState, 'genesis'>, time?: number, more: readonly Pick<ReadEntry, 'said' | 'keys'>[] = []) {
    const { logId } = log.genesis, late = more.map(({ said }) => said!), entries = [...await this.#authorityEntries(logId), ...late]
    if (late.length > 0) await prepareAuthorityHooks({ entries: late })
    return evaluateLogAuthority(log.genesis, entries, time, await this.#checkOfShown(logId, entries, more.flatMap(({ keys }) => keys)))
  }

  /** The fold behind `log.authority`, rebuilt after an authority fact arrives. */
  async #authorityFold(log: HostLogState): Promise<AuthorityFold> {
    if (log.fold !== null) return log.fold
    const state = await this.#authorityAt(log)
    const times = [...state.snapshots.keys()].sort((a, b) => a - b)
    const registers = times.map(t => state.snapshots.get(t)!)
    log.fold = { times, registers, latestTimeMs: state.latestTimeMs, signers: new Map() }
    if (this.#authorityCache !== null && log.authorityVersion) {
      const cached = this.#authorityCache.entries.get(`${log.genesis.logId}:${log.authorityVersion}`)
      if (cached !== undefined) cached.fold = { times, registers, latestTimeMs: state.latestTimeMs }
    }
    return log.fold
  }

  /** The registers after every authority fact dated before `t` (the genesis's before the first). */
  #registersBeforeInFold(log: HostLogState, fold: AuthorityFold, t: number): AuthorityRegisters {
    let lo = 0, hi = fold.times.length
    while (lo < hi) {
      const mid = (lo + hi) >> 1
      if (fold.times[mid]! <= t) lo = mid + 1
      else hi = mid
    }
    return lo === 0 ? AuthorityRegisters.initial(authorityGenesisOf(log.genesis)) : fold.registers[lo - 1]!
  }

  async #registersBefore(log: HostLogState, t: number): Promise<AuthorityRegisters> {
    // Every applied authority fact advances `authority.timeMs` in authored order; any time at or
    // after `authority.timeMs` resolves directly to `log.authority` without replaying history.
    if (t >= log.authority.timeMs) return log.authority
    return this.#registersBeforeInFold(log, await this.#authorityFold(log), t)
  }

  /**
   * The authority a fact dated `t` is admitted under: the fold through `t` (as replicas'
   * `LogAuthorityView.atTime` reads it), evaluated at `t`. A fact
   * dated after every authority fact reads the current evaluation. The service's check only keeps
   * out what no replica would take; replicas decide by their own fold.
   */
  async #registersAt(log: HostLogState, t: number, cache: Map<number, AuthorityRegisters>): Promise<AuthorityRegisters> {
    if (t >= log.authority.timeMs) return log.authority
    const fold = await this.#authorityFold(log)
    if (t > fold.latestTimeMs) return log.authority
    const cached = cache.get(t)
    if (cached !== undefined) return cached
    const registers = await this.#registersBefore(log, t)
    cache.set(t, registers)
    return registers
  }

  /**
   * Whether `principalHex` holds `cap` on `resource` (the page, a target, or a topic: `resourceTarget`)
   * under the latest authority, now. The evaluation is the one kept with the registers.
   */
  #allows(log: HostLogState, principalHex: PrincipalId, cap: string, resource: string): boolean {
    return canOn(authorityStateOf(authorityGenesisOf(log.genesis), log.authority, log.authorityEval), deviceSubjectOf(principalHex), cap, resourceTarget(log.genesis.logId, resource), this.#now())
  }

  /** Whether the log's rights are open to `principalHex` (null: whoever asks unsigned). */
  #reads(log: HostLogState, principalHex: PrincipalId | null): boolean {
    return isOpen(log.genesis) || (principalHex !== null && this.#allows(log, principalHex, 'read', log.genesis.logId))
  }

  /** Whether a member writes anything in `domain` (without it, on the page) under `registers`, those in force at an authored time (`#registersAt`). A sealed entry does not say where: the fold judges its topic. */
  #writesIn(log: HostLogState, registers: AuthorityRegisters, principalHex: PrincipalId, at: number, domain?: string): boolean {
    const evaluation = registers === log.authority ? log.authorityEval : undefined
    return holdsWithin(authorityStateOf(authorityGenesisOf(log.genesis), registers, evaluation), deviceSubjectOf(principalHex), 'write', at, domain)
  }

  /**
   * A page of a domain's entries after `cursor`: storage order (`s…`, or '' from the start), or, from
   * a boot after a checkpoint, author-time order past its cut (`t<seq>.<time>`) and then storage
   * order from where the service stood when that boot answered (entries repeat, never go missing).
   */
  /** Bounded LRU cache of immutable public CAS transfer bodies (deflated/plain + links) served by `getContent`. */
  readonly #transferCache = new Map<string, { readonly body: Uint8Array; readonly plainByteLength: number; readonly links: readonly string[] }>()
  #transferCacheBytes = 0
  #transferGeneration = 0
  #transferIdentity: object | undefined
  #transferEpoch = -1n
  readonly #pendingTransfers = new Map<string, Promise<TransferOutcome>>()
  #invalidateTransfers(): void {
    this.#transferGeneration++
    this.#transferCache.clear()
    this.#transferCacheBytes = 0
  }

  #transferCacheGet(key: string): { readonly body: Uint8Array; readonly plainByteLength: number; readonly links: readonly string[] } | undefined {
    const hit = this.#transferCache.get(key)
    if (hit === undefined) return undefined
    this.#transferCache.delete(key)
    this.#transferCache.set(key, hit)
    return hit
  }

  #transferCacheSet(key: string, entry: { readonly body: Uint8Array; readonly plainByteLength: number; readonly links: readonly string[] }): void {
    const size = entry.body.byteLength + 128 + entry.links.length * 64
    if (size > TRANSFER_CACHE_MAX_BYTES / 2) return
    const existing = this.#transferCache.get(key)
    if (existing !== undefined) {
      this.#transferCacheBytes -= existing.body.byteLength + 128 + existing.links.length * 64
      this.#transferCache.delete(key)
    }
    while (this.#transferCacheBytes + size > TRANSFER_CACHE_MAX_BYTES && this.#transferCache.size > 0) {
      const oldestKey = this.#transferCache.keys().next().value!
      const oldest = this.#transferCache.get(oldestKey)!
      this.#transferCacheBytes -= oldest.body.byteLength + 128 + oldest.links.length * 64
      this.#transferCache.delete(oldestKey)
    }
    this.#transferCache.set(key, entry)
    this.#transferCacheBytes += size
  }

  /** Wait for any in-flight write to commit so read-only calls stay linearizable without serializing against each other. */
  async #awaitCommitted(): Promise<void> {
    await this.#queue
  }

  async #getCommitted<T>(key: string, store = this.store): Promise<T | null> {
    const bytes = await store.get(key)
    return bytes === null ? null : decodeRecord<T>(bytes)
  }

  /** The entries after `cursor`. One of an earlier store of the log is as good as none: what a restore brought back is read from the start. */
  async #entryPage({ genesis: { logId }, store }: HostLogState, domain: string, cursor: string, limit: number, committedOnly = false): Promise<{ entries: StoredLogEntry[]; more: boolean; next: string }> {
    const at = CURSOR.exec(cursor)
    if (cursor !== '' && at === null) throw new Error('PULL_CURSOR_INVALID')
    const [, , seq, timeSeq, timeKey] = at?.[1] === store ? at : []
    const entries: StoredLogEntry[] = []
    let size = 0
    const full = (bytes: number) => entries.length >= limit || (entries.length > 0 && size + bytes > LOG_BATCH_BYTES)
    if (timeSeq !== undefined) {
      const prefix = EntryKeys.byTime(logId, domain)
      const after = prefix + timeKey!
      let last = timeKey!
      const rows: BytesStoreEntry[] = []
      for await (const row of this.store.iteratePrefix(prefix, { after, limit: limit + 2 })) {
        if (row.key > after) rows.push(row)
        if (rows.length > limit) break
      }
      // Entries in the order of their times lie apart in the store: read together, more and more at a time
      for (let i = 0, width = 8; i < rows.length; i += width, width = Math.min(2 * width, 128)) {
        const read = await Promise.all(rows.slice(i, i + width).map(async row => {
          const key = decodeRecord<string>(row.value)
          return [row.key, committedOnly ? await this.#getCommitted<StoredLogEntry>(key) : await this.#get<StoredLogEntry>(key)] as const
        }))
        for (const [key, entry] of read) {
          if (entry === null) continue
          const bytes = encodeRecord(entry).length
          if (full(bytes)) return { entries, more: true, next: `${store}.t${timeSeq}.${last}` }
          entries.push(entry)
          size += bytes
          last = key.slice(prefix.length)
        }
      }
    }
    const from = timeSeq ?? seq ?? ''
    const prefix = EntryKeys.entries(logId, domain)
    const after = prefix + from
    let next = from === '' ? '' : `${store}.s${from}`
    for await (const row of this.store.iteratePrefix(prefix, { after, limit: limit - entries.length + 1 })) {
      if (row.key <= after) continue // A BytesStore may ignore the range hint.
      if (full(row.value.length)) return { entries, more: true, next }
      entries.push(decodeRecord<StoredLogEntry>(row.value))
      size += row.value.length
      next = `${store}.s${row.key.slice(prefix.length)}`
    }
    return { entries, more: false, next }
  }

  /** How far ahead of this clock a domain's facts may be dated (the policy's, or the default's with no policy). */
  #maxFutureSkewMs(genesis: DomainLogGenesis, domain: string): number {
    return finalityOf(genesisRegistersOf(genesis), domain)?.maxFutureSkewMs ?? DEFAULT_SETTLEMENT.maxFutureSkewMs
  }

  async #submitAuthorityEntry(logId: string, given: GivenEntry, options?: { readonly lockboxes?: readonly GroupLockbox[] }): Promise<AuthorityFactResult> {
    const log = await this.#getLog(logId), signers = await this.#signersOf(logId, given)
    if (signers?.needsKey() === true) return KEY_NEEDED
    const read = this.#readGiven(logId, genesisRecordOf(log.genesis, AUTHORITY_DOMAIN)!, given, signers)
    const result = 'ok' in read ? read : await this.#judgeAuthorityEntry(log, read, signers!.holds, options), by = 'ok' in read ? null : read.said!.by
    if (by !== null && this.#allows(log, by, 'read', logId)) return result
    if (result.ok) return { ...result, standing: this.#standingOf(log, by!) }
    // Why, in words, is for those who read the log
    return isOpen(log.genesis) ? result : { ...result, reason: result.code }
  }

  async #judgeAuthorityEntry(log: HostLogState, checked: ReadEntry, holds: () => boolean, options?: { readonly lockboxes?: readonly GroupLockbox[] }): Promise<AuthorityFactResult> {
    const { logId } = log.genesis, { row, said: entry, keys } = checked, said = entry!, factId = said.id
    if (await this.#storedCopy(logId, AUTHORITY_DOMAIN, factId) !== null) {
      return { ok: false, code: 'DUPLICATE_FACT', reason: 'this entry of the authority is already held' }
    }
    const refused = this.#refusedSigners(log, checked, holds)
    if (refused !== null) return refused
    // A binding declares its module, imports, config and initial state: folds read them from here
    const absent = await this.#absentContent(logId, contentOf(row))
    if (absent !== null) {
      return { ok: false, code: 'CONTENT_UNAVAILABLE', reason: `CONTENT_UNAVAILABLE: the entry declares content ${absent} the log does not hold; put it first (putContent)` }
    }
    const authorTime = row.at
    // Dated before the log existed: every replica refuses it (`before_genesis`), so it is never stored
    if (authorTime < log.genesis.createdAtMs) {
      return { ok: false, code: 'BEFORE_GENESIS', reason: `BEFORE_GENESIS: authored at ${authorTime}, before the log was created at ${log.genesis.createdAtMs}` }
    }
    const skew = this.#maxFutureSkewMs(log.genesis, AUTHORITY_DOMAIN)
    if (authorTime > this.#now() + skew) {
      // Held by replicas until due: the author retries then (nothing about it is wrong)
      return { ok: false, code: 'FACT_FROM_FUTURE', retryAtMs: authorTime - skew, reason: `FACT_FROM_FUTURE: dated more than ${skew} ms ahead; retry at ${authorTime - skew}` }
    }
    const genesis = authorityGenesisOf(log.genesis)
    // Judged where it falls in authored order: under the authority before its author time, at that time
    // Fold stored authority facts on first authority write after reopen so corrupted records never admit.
    const fold = await this.#authorityFold(log)
    const prior = this.#registersBeforeInFold(log, fold, authorTime)
    // Who is not on the page writes to it here and now. A clock that is behind would date the entry into a window that is closed for the others.
    // The keys that say who signs may have been away for days: what they send counts from when the service saw it
    if (authorTime < this.#now() - skew && !isJoined(prior, said.by) && !said.says.every(s => s.relation.startsWith('signers_'))) {
      return { ok: false, code: 'FACT_STALE', nowMs: this.#now(), reason: 'FACT_STALE: a key that is not on the page yet dates its entries by the service clock' }
    }
    // Whose word it shows, their keys are here or come with it
    const check = await this.#checkOfShown(logId, [said], keys), beside = keysBeside(keys)
    if (said.shown.length > 0 && signersIn(said).some(id => beside(id) === null)) return KEY_NEEDED
    await prepareAuthorityHooks({ entries: [said], registers: prior })
    const res = applyAuthorityEntry(genesis, prior, evaluateAuthority(genesis, prior), said, authorTime, undefined, check)
    if (!res.ok) return res
    // A key that comes to the log for such an account
    if (this.#isSuspended({ genesis: log.genesis, authority: res.registers }, said.by)) return suspended(said.by)
    // Chunk-aware host ingress coalescing for idempotent `import` / `track_activate` relays (§5.6).
    if (said.says.length === 1) {
      const decoded = readStatement(said.says[0]!.relation, said.says[0]!.value), authorHex = said.by
      if (decoded?.relation === 'import') {
        const cut: ExportedViewCut = decoded.cut
        const held = log.authority.imports.get(decoded.alias)
        const chunk = decoded.proofs?.chunk
        const isPartial = chunk?.partial === true || decoded.grants?.partial === true
        const alreadyActive = !isPartial && decoded.grants === undefined && decoded.proofs !== undefined &&
          held !== undefined && held.staged === undefined && held.sourceDomain === cut.domain &&
          held.opaqueGroupId === decoded.proofs.opaquePrivateCommitment?.sourceGroupId &&
          (decoded.proofs.entries ?? []).every(e => held.entries?.has(e.key)) &&
          (decoded.proofs.ranges ?? []).every(r => held.ranges?.has(r.prefix)) &&
          held.sourceLogId === decoded.sourceLogId && held.viewName === decoded.viewName
          && held.cutTimeMs === cut.cutTimeMs && held.root === cut.viewRoot
        const alreadyStagedChunk = isPartial && chunk !== undefined
          && held?.pending?.get(authorHex)?.cutTimeMs === cut.cutTimeMs
          && held?.pending?.get(authorHex)?.viewRoot === cut.viewRoot
          && held?.pending?.get(authorHex)?.chunks.get(chunk.chunkIndex)?.chunkDigest === chunk.chunkDigest
        if (alreadyActive || alreadyStagedChunk) {
          return {
            ok: true,
            deduplicated: true,
            entry: row,
            factId,
          }
        }
      } else if (decoded?.relation === 'track_activate') {
        const tr = log.authority.tracks.get(decoded.trackId)
        if (tr !== undefined && !tr.soaking.has(decoded.key) && (tr.activeSeqs.get(decoded.key) ?? 0) >= decoded.seq) {
          return {
            ok: true,
            deduplicated: true,
            entry: row,
            factId,
          }
        }
      }
    }
    const before = log.authority
    // A fact dated after every held one (the usual case) ends the authored order: the fold through
    // it is the fold before it plus this fact, so nothing is replayed. One sorting inside the held
    // facts is folded again from the start, taking the held facts on the store's word (they were
    // checked when admitted, and this one just now)
    const atTip = authorTime > fold.latestTimeMs
    const registers = atTip ? res.registers : (await this.#authorityAt(log, undefined, [checked])).registers
    // An entry whose key epoch another one took stays valid where it is held already (`applyAuthorityEntry`).
    // One that comes only now is asked for again, with a key for the epoch after
    for (const a of said.says.map(assertionOf)) {
      if (a?.relation === 'group_epoch' && registers.groups.get(a.group)?.commitments.get(a.epoch) !== a.keyCommitment) {
        return { ok: false, code: 'AUTHORITY_MALFORMED', reason: `group ${a.group} already has an epoch ${a.epoch}` }
      }
    }
    const boxes = await this.#checkLockboxes(log, registers, options?.lockboxes ?? [], said.by)
    if (!boxes.ok) return { ok: false, code: 'LOCKBOX_REJECTED', reason: boxes.reason }
    await this.#storeEntry(logId, { row, said, keys }, skew)
    log.authority = registers
    log.authorityEval = evaluateAuthority(genesis, registers)
    log.authorityEvalFor = registers
    if (atTip) {
      // A role a key never held may now be held: only the positive answers stay known
      const signers = new Map([...fold.signers].filter(([, holds]) => holds))
      log.fold = { times: [...fold.times, authorTime], registers: [...fold.registers, registers], latestTimeMs: authorTime, signers }
    } else {
      log.fold = null
    }
    this.#saveAuthority(log)
    for (const lb of boxes.fresh) await this.#putLockbox(log, lb)
    await this.#forgetWithdrawn(log, before)
    this.#authorityChanges.push([logId, { before, after: log.authority, factId, authorTimeMs: authorTime }])
    return { ok: true, entry: receiptOf(row), factId }
  }

  /**
   * The host's sign-in attestation service: after OAuth sign-in (or a passkey keyring check) it
   * signs that `deviceHex` acts for `accountId` on `logId`. It is trusted only when the log names
   * this host among its `trustedIssuers`, and the log's rules still check freshness and removal.
   */
  issueJoinAttestation(
    logId: string,
    params: {
      readonly deviceHex: string
      readonly accountId: string
      readonly issuedAtMs: number
      readonly ttlMs?: number
      /** Organization groups the host verified the account belongs to (grants to `org:<kind>:<id>` read them). */
      readonly groups?: readonly string[]
      /** The invitation that lets the account in, where nothing else does: the attestation is then good for its redemption only. */
      readonly inviteId?: string
      /** What the key may do, where it is none of the person's devices and only works for them. */
      readonly limit?: KeyLimit
    },
  ): JoinAttestation {
    const expiresAtMs = params.issuedAtMs + (params.ttlMs ?? 600_000)
    const groups = canonicalOrgGroups(params.groups ?? [])
    if (!validOrgGroups(groups)) throw new Error(`JOIN_ATTESTATION_GROUPS: at most ${MAX_ATTESTED_GROUPS} groups named <kind>:<name>`)
    const signatureHex = signJoinAttestation(this.identity.signingSeed, {
      logId,
      deviceHex: params.deviceHex,
      accountId: params.accountId,
      issuedAtMs: params.issuedAtMs,
      expiresAtMs,
      groups,
      ...(params.inviteId !== undefined ? { inviteId: params.inviteId } : {}),
      ...(params.limit !== undefined ? { limit: params.limit } : {}),
    })
    return {
      issuerHex: this.identity.publicKeyHex, issuedAtMs: params.issuedAtMs, expiresAtMs, signatureHex,
      ...(groups.length > 0 ? { groups } : {}), ...(params.inviteId !== undefined ? { inviteId: params.inviteId } : {}), ...(params.limit !== undefined ? { limit: params.limit } : {}),
    }
  }

  /**
   * RTT #2 for brand-new devices: the device's signed `join`, carrying an issuer attestation,
   * is checked by the authority fold at the authority clock (§1.1, §11.2). What the device then
   * holds comes from the page's grants (to its account, `@signed-in`, its org groups), never from the device.
   * The answer has what it opens the log with: `genesis`. While it does not read the log that is null, and `standing` says how it stands.
   */
  selfAdmit(
    logId: string,
    params: {
      readonly join: GivenEntry
      readonly lockboxes?: readonly GroupLockbox[]
    },
  ): Promise<
    | { readonly ok: true; readonly entry: EntryReceipt; readonly lockboxes: readonly GroupLockbox[]; readonly genesis: DomainLogGenesis | null; readonly standing: LogStanding | null }
    | Extract<AuthorityFactResult, { readonly ok: false }>
  > {
    return this.#run(async () => {
      const res = await this.#submitAuthorityEntry(logId, params.join, params.lockboxes ? { lockboxes: params.lockboxes } : undefined)
      if (!res.ok) return res
      const log = await this.#getLog(logId)
      const deviceHex = bytesToHex(decodeEntry(params.join.entry).head.by) as PrincipalId
      return { ok: true, entry: res.entry, lockboxes: await this.#lockboxesFor(log, deviceHex), ...(this.#reads(log, deviceHex) ? { genesis: log.genesis, standing: null } : { genesis: null, standing: this.#standingOf(log, deviceHex) }) }
    })
  }

  /**
   * Serve genesis, eligible checkpoints, each readable domain's first page of entries (after the
   * device's cursor, else past the checkpoint's cut) and of the votes on them, and, for authenticated
   * members, their epoch lockboxes.
   */
  async boot(request: BootRequest): Promise<BootResponse> {
    const { reader } = request
    // The signature is checked outside the write queue: it takes time and changes nothing
    const problem = reader === undefined ? null : this.#requestProblem(reader, 'read', request.logId)
    if (problem !== null) throw new Error(problem)
    return await (async () => {
      let log: HostLogState
      let authenticated = false
      let principalHex: PrincipalId | null = null
      let seqNow: number

      if (reader === undefined) {
        // Unauthenticated public boot is strictly read-only: await committed writes and read concurrently.
        await this.#awaitCommitted()
        const cached = this.#logs.get(request.logId)
        log = cached !== undefined && !cached.deleted ? cached : await this.#run(() => this.#getLog(request.logId))
        seqNow = this.#seq ?? (await this.#getCommitted<number>(LogStoreKeys.seq)) ?? 0
      } else {
        const auth = await this.#run(async () => {
          const loaded = await this.#getLog(request.logId)
          const taken = await this.#takeRequest(loaded, reader, null)
          if (!taken.ok) throw new Error(taken.reason)
          const candidateHex = taken.signerHex
          const canRead = this.#allows(loaded, candidateHex, 'read', request.logId)
          const seq = this.#seq ?? (await this.#get<number>(LogStoreKeys.seq)) ?? 0
          return { log: loaded, authenticated: canRead, principalHex: canRead ? candidateHex : null, seqNow: seq }
        })
        log = auth.log
        authenticated = auth.authenticated
        principalHex = auth.principalHex
        seqNow = auth.seqNow
      }

      if (!this.#reads(log, principalHex)) throw new Error('LOG_PRIVATE: only a key on it reads this log; `standing` says what the log holds of one')
      const prefetch = this.#prefetch?.(request.logId)
      const groupEpochs: Record<string, { readonly currentEpoch: number; readonly minWriteEpoch: number }> = {}
      for (const [gName, gState] of log.authority.groups.entries()) {
        groupEpochs[gName] = { currentEpoch: gState.currentEpoch, minWriteEpoch: gState.minWriteEpoch }
      }

      const bestCheckpoints: Record<string, OfferedCheckpoint | null> = {}
      const deltaEntries: Record<string, readonly StoredLogEntry[]> = {}
      const cursors: Record<string, string> = {}
      const votes: Record<string, readonly StoredLogEntry[]> = {}
      const voteCursors: Record<string, string> = {}
      const logId = request.logId
      const firstPages: Record<string, BootResponse['firstPages'][string]> = {}
      const visibleSpecs = logRecordsOf(log.genesis).filter(spec => authenticated || isOpen(log.genesis, spec.domain))
      const [domainResults, lockboxes] = await readTogether(
        Promise.all(visibleSpecs.map(async spec => {
          const domain = spec.domain
          const best = request.checkpoints === false || log.authority.approvalScope === 'every'
            ? null : this.#standing(log, await this.#getCommitted<LogCheckpoint>(EntryKeys.checkpoint(logId, domain)))
          // A device that holds a cursor goes on from it; one starting from a checkpoint gets the entries
          // dated past its cut, then everything stored since this answer; any other replays from the start
          // One of a store before this one is as good as none
          const at = request.cursors?.[domain], known = at === undefined || at === '' || at.startsWith(log.store) ? at : undefined
          const cursor = known ?? (best !== null ? `${log.store}.t${logTimeKey(seqNow)}.${logTimeKey(best.throughMs)}-~` : '')
          // Read independent indexes together from committed storage without holding the write queue
          const [page, voted] = await readTogether(
            this.#entryPage(log, domain, cursor, BOOT_DELTA_ENTRIES, true),
            // As the entries: past the checkpoint's cut. A device that holds a cursor pulls them from its own
            this.#votePage(log, domain, known === undefined ? cursor : undefined, BOOT_DELTA_ENTRIES, true),
          )
          const before = known !== undefined ? [] : await Promise.all((best?.before ?? []).map(async ([, copy]) => {
            const key = await this.#getCommitted<string>(LogStoreKeys.fact(logId, votesDomain(domain), copy))
            return key && this.#getCommitted<StoredLogEntry>(key)
          }))
          return { domain, best, known, page, voted: { ...voted, entries: [...before.flatMap(vote => vote || []), ...voted.entries] } }
        })),
        principalHex ? this.#lockboxesForCommitted(log, principalHex) : Promise.resolve([]),
      )
      const offered = domainResults.flatMap(({ best, known }) => known === undefined && best !== null ? [best] : [])
      const roots = [...(request.pictures === true ? offered.flatMap(({ picture }) => picture === undefined ? [] : [contentRootOf(picture)]) : []), ...offered.flatMap(({ bundle }) => bundle?.roots ?? [])]
      // Without it the device asks for the same, one round later
      const content = roots.length === 0 ? [] : (await this.getContent(logId, roots, { encodings: ['deflate-raw'], closure: true }).catch(() => ({ nodes: [] }))).nodes
      for (const { domain, best, known, page, voted } of domainResults) {
        bestCheckpoints[domain] = best === null || known !== undefined ? best : checkpointBeside(best, voted.entries)
        deltaEntries[domain] = page.entries
        cursors[domain] = page.next
        if (known === undefined) { votes[domain] = voted.entries; voteCursors[domain] = voted.next }
        // Completeness belongs to a domain. A partial sibling must not force another
        // authority read, or another pull of a complete application history.
        if (known === undefined && best === null) {
          firstPages[domain] = { entries: page.entries.length, votes: voted.entries.length, more: page.more || voted.more }
        }
      }
      // Who goes on from a cursor has the keys that came first before it. Those of the roots go to who starts from one
      const keys = await this.#keysBesides(log, domainResults.map(({ domain, known, page }) => ({ after: known, rows: [...page.entries, ...votes[domain] ?? []] })), offered.flatMap(cp => cp.votes))
      return {
        authenticated, principalHex, genesis: log.genesis, keys,
        firstPages, bestCheckpoints, content, deltaEntries, cursors, votes, voteCursors, nowMs: this.#now(), groupEpochs, ...(prefetch ? { prefetch } : {}), ...(log.restored ? { restored: log.store } : {}),
        lockboxes,
      }
    })()
  }

  async #lockboxesFor(log: HostLogState, principalHex: PrincipalId): Promise<GroupLockbox[]> {
    return (await this.#keptFor(log, principalHex)).filter(lb => this.#inForce(log.authority, lb))
  }

  /** All that are kept, also those that count no more. */
  async #keptFor(log: HostLogState, principalHex: PrincipalId): Promise<GroupLockbox[]> {
    return (await this.#scan(LogStoreKeys.recipientLockboxes(log.genesis.logId, principalHex))).map(e => decodeRecord<GroupLockbox>(e.value))
  }

  async #lockboxesForCommitted(log: HostLogState, principalHex: PrincipalId): Promise<GroupLockbox[]> {
    const out: GroupLockbox[] = []
    for await (const e of this.store.iteratePrefix(LogStoreKeys.recipientLockboxes(log.genesis.logId, principalHex))) {
      const lb = decodeRecord<GroupLockbox>(e.value)
      if (this.#inForce(log.authority, lb)) out.push(lb)
    }
    return out
  }

  // --- Entries ---

  /**
   * Sequence a public fact or encrypted fact envelope into a domain.
   * Enforces:
   *  - minWriteEpoch ingress gating (`EPOCH_ROTATION_REQUIRED`),
   *  - tumbling ingress rate windows (`INGRESS_RATE_LIMITED`),
   *  - ML-DSA-65 signatures.
   */
  submitEntry(
    logId: string,
    params: {
      readonly domain: string
    } & GivenEntry,
  ): Promise<SubmitEntryResult> {
    return this.submitEntries(logId, { domain: params.domain, items: [params] }).then(r => r[0]!)
  }

  /** Store up to `SUBMIT_BATCH_ENTRIES` facts of one domain; a result per item. */
  submitEntries(
    logId: string,
    params: {
      readonly domain: string
      readonly items: readonly GivenEntry[]
      readonly content?: PutContentRequest
    },
  ): Promise<readonly SubmitEntryResult[]> {
    if (params.items.length > SUBMIT_BATCH_ENTRIES) return Promise.reject(new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`))
    if (params.items.length === 0) return Promise.resolve([])
    // When small public CAS nodes ride inline on `submitEntries`, ingest them and the facts in
    // one atomic service transaction (1 RTT instead of `putContent` + `submitEntries`).
    if (params.content !== undefined) {
      const content = params.content
      if (content.logId !== logId) return Promise.reject(new Error('CONTENT_UNAUTHORIZED:REQUEST_LOG_MISMATCH'))
      return this.#run(async () => {
        const { plainNodes } = await this.#ingestContent(content)
        return this.#submitEntries(logId, params.domain, params.items, plainNodes)
      })
    }
    // Coalesce durable writes; each entry still gets its own result.
    const key = `${logId}\0${params.domain}`
    return new Promise<readonly SubmitEntryResult[]>((resolve, reject) => {
      let q = this.#submitQueues.get(key)
      if (q === undefined) this.#submitQueues.set(key, (q = { waiters: [], scheduled: false }))
      q.waiters.push({ items: params.items, resolve, reject })
      if (!q.scheduled) this.#scheduleSubmits(key, logId, params.domain)
    })
  }

  /**
   * Store entries of several domains of a log, `authority` too, all or none. Each is checked in
   * order, under what the ones before it leave: a member's admission with its first write, a key
   * group's epoch with its lockboxes and what is sealed under it. An entry the log holds already
   * counts as stored, so the call may be repeated when its answer was lost.
   */
  submitTogether(logId: string, params: { readonly entries: readonly JointEntry[]; readonly content?: PutContentRequest }): Promise<SubmitTogetherResult> {
    return this.#run(async () => ({ ok: true as const, entries: await this.#submitTogether(logId, params) }))
      .catch((err: unknown) => {
        if (err instanceof JointRefusal) return { ok: false as const, index: err.index, refusal: err.refusal }
        throw err
      })
  }

  async #submitTogether(logId: string, { entries = [], content }: Pick<OpenLogParams, 'entries' | 'content'>): Promise<EntryReceipt[]> {
    if (entries.length > SUBMIT_BATCH_ENTRIES) throw new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`)
    if (content !== undefined && content.logId !== logId) throw new Error('CONTENT_UNAUTHORIZED:REQUEST_LOG_MISMATCH')
    const plainNodes = content === undefined ? undefined : (await this.#ingestContent(content)).plainNodes
    const stored: EntryReceipt[] = []
    for (const [index, { domain, lockboxes, ...item }] of entries.entries()) {
      const refuse = (refusal: JointRefusal['refusal']): never => { throw new JointRefusal(index, refusal) }
      let result: SubmitEntryResult | AuthorityFactResult
      if (domain === AUTHORITY_DOMAIN) {
        const log = await this.#getLog(logId), read = this.#readGiven(logId, genesisRecordOf(log.genesis, domain)!, item, await this.#signersOf(logId, item))
        if ('ok' in read) return refuse(read)
        const held = await this.#storedCopy(logId, domain, read.row.copy)
        result = held !== null ? { ok: true, entry: receiptOf(held) } : await this.#submitAuthorityEntry(logId, item, lockboxes === undefined ? undefined : { lockboxes })
      } else {
        if (lockboxes !== undefined) return refuse({ ok: false, code: 'LOCKBOX_REJECTED', reason: 'Lockboxes go with the entry of the authority that starts or lists their epoch' })
        result = (await this.#submitEntries(logId, domain, [item], plainNodes))[0]!
      }
      if (!result.ok) return refuse(result)
      stored.push(result.entry)
    }
    return stored
  }

  #scheduleSubmits(key: string, logId: string, domain: string): void {
    const q = this.#submitQueues.get(key)!
    q.scheduled = true
    const wait = this.#batchWindowMs === 0 ? 0 : Math.max(0, (this.#lastBatchAt.get(key) ?? -Infinity) + this.#batchWindowMs - this.#now())
    const flush = () => {
      // A waiter hears of its entries once they are stored, or that they are not
      const taken: SubmitWaiter[] = []
      this.#run(() => this.#flushSubmits(key, logId, domain, taken)).then(results => {
        let at = 0
        for (const w of taken) w.resolve(results.slice(at, at += w.items.length))
      }, err => { for (const w of taken) w.reject(err) })
    }
    if (wait > 0) setTimeout(flush, wait)
    else flush()
  }

  /** Commit the waiting submits of one domain, up to a batch at a time; `taken` gets the waiters of this one. */
  async #flushSubmits(key: string, logId: string, domain: string, taken: SubmitWaiter[]): Promise<SubmitEntryResult[]> {
    const q = this.#submitQueues.get(key)
    if (q === undefined) return []
    let count = 0
    while (q.waiters.length > 0 && count + q.waiters[0]!.items.length <= SUBMIT_BATCH_ENTRIES) {
      const w = q.waiters.shift()!
      taken.push(w)
      count += w.items.length
    }
    if (q.waiters.length === 0) this.#submitQueues.delete(key)
    else {
      // The rest go in the next batch, at once
      q.scheduled = false
      this.#lastBatchAt.delete(key)
      this.#scheduleSubmits(key, logId, domain)
    }
    const results = await this.#submitEntries(logId, domain, taken.flatMap(w => w.items))
    if (this.#batchWindowMs > 0) this.#lastBatchAt.set(key, this.#now())
    return results
  }

  /** Check each item independently; a retry answers with the entry already stored. */
  async #submitEntries(
    logId: string,
    domain: string,
    items: readonly GivenEntry[],
    inlineNodes?: ReadonlyMap<string, Uint8Array>,
  ): Promise<SubmitEntryResult[]> {
    this.#touched.add(logId)
    const log = this.#logs.get(logId) ?? (await this.#load(logId))
    if (!log || log.deleted) return items.map(() => ({ ok: false, code: 'UNKNOWN_LOG', reason: `Log ${logId} not found` }))
    const spec = genesisRecordOf(log.genesis, domain), on = votedOn(domain)
    if (items.length > SUBMIT_BATCH_ENTRIES) throw new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`)
    const batch = new Map<string, PendingEntry>()
    if (log.authorityEvalFor !== log.authority) {
      log.authorityEval = evaluateAuthority(authorityGenesisOf(log.genesis), log.authority)
      log.authorityEvalFor = log.authority
    }
    const evaluations = new Map<number, AuthorityRegisters>()
    const admitted: (SubmitEntryResult | PendingEntry)[] = []
    for (const item of items) admitted.push(await this.#admitEntry(log, spec, on, item, batch, evaluations))
    const pending = [...batch.values()]
    if (pending.length === 0) return admitted as SubmitEntryResult[]
    if (inlineNodes !== undefined && inlineNodes.size > 0) {
      const announced = this.#announce(logId)
      const map = announced.inlineNodes ??= new Map<string, Uint8Array>()
      for (const [h, b] of inlineNodes) map.set(h, b)
    }
    const skew = this.#maxFutureSkewMs(log.genesis, on ?? domain)
    const entries: StoredLogEntry[] = []
    for (const entry of pending) entries.push(await this.#storeEntry(logId, entry, skew))
    return admitted.map(a => 'pendingIndex' in a ? { ok: true, entry: receiptOf(entries[a.pendingIndex]!) } : a)
  }

  /** The signers of what somebody gave. Null where it is no entry at all. */
  async #signersOf(logId: string, { entry, keys }: GivenEntry): Promise<GivenSigners | null> {
    let outer: OuterEntry, ids: PrincipalId[]
    try { outer = outerEntry(entry); ids = entrySigners([entry]).map(id => bytesToHex(id) as PrincipalId) } catch (err) { throwHostFault(err); return null }
    const beside = keysBeside(keys), left = ids.filter(id => beside(id) === null), known = left.length === 0 ? null : await this.#keysOf(logId, left)
    const keyOf: KeyOf = id => beside(id) ?? known?.get((typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId)?.key ?? null
    let held: boolean | undefined
    const holds = () => held ??= entryHolds(outer, keyOf)
    return { outer, keyOf, holds, needsKey: () => left.length > 0 && !holds() }
  }

  /** What somebody gave, read and found to belong in `spec`'s domain; nothing of it is checked yet but its form. */
  #readGiven(logId: string, spec: DomainRecord, { entry }: GivenEntry, signers: GivenSigners | null): { readonly ok: false; readonly code: 'ENTRY_INVALID'; readonly reason: string } | ReadEntry {
    try {
      const { row, outer } = entryRow(logId, spec, entry)
      return { row, outer, said: 'sealing' in outer.entry ? null : readEntry(outer.entry, outer), keys: signerKeys([entry], signers!.keyOf) }
    } catch (err) { throwHostFault(err); return { ok: false, code: 'ENTRY_INVALID', reason: errorMessage(err) } }
  }

  /** Whether this key signs the log's roots, or a policy of `domain` names it, or a role that it held at some state of the authority. */
  async #mayVote(log: HostLogState, domain: string, by: PrincipalId): Promise<boolean> {
    if ((log.authority.domainFinality.get(domain) ?? []).some(({ verifier: { policy } }) => isSequencePolicy(policy) && sequenceMembers(policy).some(m => principalOf(m.key) === by))) return true
    if (Object.hasOwn(log.authority.signerLists.get(rootsList(log.authority.signerLists, domain))?.signers ?? {}, by)) return true
    for (const policy of this.#policiesOf(log, domain)) if (await this.#maySign(log, policy, by)) return true
    return false
  }

  /** Whether a reader of `label`'s epoch had lost read by `atMs`: what is sealed for it then would still reach them. */
  async #epochOver(log: HostLogState, label: string, epoch: number, atMs: number, evaluations: Map<number, AuthorityRegisters>): Promise<boolean> {
    const registers = await this.#registersAt(log, atMs, evaluations)
    return epochReaderExpired(() => authorityStateOf(authorityGenesisOf(log.genesis), registers, registers === log.authority ? log.authorityEval : undefined), registers, label, epoch, atMs)
  }

  /**
   * An entry's guest standing (`guestStanding`) under `registers`, the authority through its author
   * time, as every replica judges it: the topic of every command open to guests, and nothing else in
   * it but what `GUEST_NOTES` names. The latest authority only narrows
   * it: a ban or a closed topic since refuses it, as it would any guest write dated back. An
   * admission since does not: its author is a member there, so no guest, yet its write, on its way
   * when the admission folded, was a guest's at its time (specs/tla/GuestQuota.tla `NoLostWrite`).
   */
  async #guestOf(log: HostLogState, registers: AuthorityRegisters, domain: string, entry: LogEntry): Promise<{ readonly account: string | null; readonly joins?: unknown } | undefined> {
    if (!opensWrites(registers)) return undefined
    const genesis = authorityGenesisOf(log.genesis), authorHex = entry.by, account = credentialOf(entry)?.accountId
    const admittedSince = !isJoined(registers, authorHex) && isJoined(log.authority, authorHex) &&
      !isBannedSigner(log.authority, authorHex) && (account === undefined || !log.authority.banned.has(accountSubject(account)))
    if (entry.says.length > 0 || entry.notes.some(note => !GUEST_NOTES.has(note.relation))) return undefined
    const claims = claimsIn(entry)
    if (claims.length !== entry.notes.filter(note => note.relation === 'claim').length || claims.some(claim => claim.kind !== 'execution')) return undefined
    let standing: { readonly account: string | null; readonly joins?: unknown } | undefined
    for (const { topic } of entry.commands) {
      const next = guestStanding(genesis, registers, entry, topic, this.#now())
      if (next === undefined) return undefined
      if (!admittedSince && guestStanding(genesis, log.authority, entry, topic, this.#now()) === undefined) return undefined
      // One entry is a joining member's write or a guest's, never both
      if (standing !== undefined && (standing.joins === undefined) !== (next.joins === undefined)) return undefined
      standing = next
    }
    if (claims.length > 0 && !claimsDecided(log, entry)) return undefined
    if (standing === undefined && claims.length > 0) {
      // Claims that a guest makes after the command (`attest: 'deferred'`): each has to name an entry
      // of commands that this same guest wrote here
      for (const { context } of claims) {
        const of = (context as { readonly of?: unknown } | null)?.of
        const prior = typeof of === 'string' && /^[0-9a-f]{64}$/u.test(of) ? (await this.#storedCopy(log.genesis.logId, domain, of))?.entry : undefined
        const said = prior === undefined ? null : readEntry(decodeEntry(prior))
        if (said === null || said.by !== authorHex || commandTopics(said).length === 0) return undefined
      }
      standing = guestContentStanding(genesis, log.authority, authorHex, credentialOf(entry), this.#now())
    }
    return standing
  }

  /**
   * Check a guest's entry against the log's guest limits as every replica counts them
   * (log-guest-quota.ts): with the guest facts held in the window of its author time, in authored
   * order. Refused for good (`quota`) when it would be excluded, or when the window already holds
   * twice a limit's facts of its key, account or of all guests (an author dating facts ever earlier
   * would otherwise have each stored while pushing a later one out). Kept with the log, so a
   * restarted service counts the same. Taken: it joins the window's index.
   */
  async #checkGuestQuota(log: HostLogState, row: StoredLogEntry, entry: LogEntry): Promise<SubmitEntryResult | null> {
    const logId = log.genesis.logId, { domain, at: t, copy: factId } = row
    const item = await this.#guestQuotaItemAt(log, row, entry)
    // Claims that a guest makes later (`attest: 'deferred'`) are not counted: each of them
    // names a command of the same guest, which was (`#guestOf`), so the commands bound them
    if (item === null && commandTopics(entry).length === 0) return null
    if (item === null) return { ok: false, code: 'UNAUTHORIZED', reason: 'no guest standing at the entry\'s date' }
    const { from, to } = guestQuotaWindow(t, item.limits)
    const held: GuestQuotaItem[] = []
    const prefix = EntryKeys.guests(logId)
    // The window, and before it the look back that says whether a key is new (counted as they stand)
    const since = Math.max(0, Math.min(from, t - guestQuotaLookBackMs(item.limits)))
    for (const row of await this.#scanRange(prefix, logTimeKey(since), logTimeKey(to))) {
      const c = decodeRecord<HeldGuestFact>(row.value)
      if (c.id === factId || log.authority.withdrawn.has(domainFactKey(c.domain, c.id))) continue
      const regs = await this.#registersBefore(log, c.t)
      if (opensGuestWrites(regs)) held.push({ ...c, limits: guestLimitsOf(regs.guestLimits), ...(c.t < from ? { decided: true as const } : {}) })
    }
    const l = item.limits
    const inWindow = held.filter(h => h.t >= from)
    const crowded = inWindow.length >= 2 * l.perLog || inWindow.filter(h => h.key === item.key).length >= 2 * l.perKey ||
      (item.account !== null && inWindow.filter(h => h.account === item.account).length >= 2 * l.perAccount)
    if (crowded || guestQuotaExcluded([...held, item]).has(factId)) {
      return { ok: false, code: 'quota', reason: `past the log's guest limits in the window ${from}..${to} of its author time` }
    }
    this.#put(prefix + logTimeKey(t) + '-' + factId, { id: factId, domain, t, key: item.key, account: item.account, bytes: item.bytes } satisfies HeldGuestFact)
    return null
  }

  /** `entry` as the guest limits count it, under the authority through its date (as replicas fold it). */
  async #guestQuotaItemAt(log: HostLogState, row: StoredLogEntry, entry: LogEntry): Promise<GuestQuotaItem | null> {
    return guestQuotaItem(entry, row.entry!.length, authorityGenesisOf(log.genesis), await this.#registersBefore(log, row.at))
  }

  /** Rows of `prefix` whose key after it lies in `[from, to)` (fixed-width keys), with this transaction's writes. */
  async #scanRange(prefix: string, from: string, to: string): Promise<BytesStoreEntry[]> {
    const out = new Map<string, Uint8Array>()
    for await (const row of this.store.iteratePrefix(prefix, { after: prefix + from, before: prefix + to })) {
      const rest = row.key.slice(prefix.length)
      if (rest < from) continue
      if (rest >= to) break
      out.set(row.key, row.value)
    }
    for (const [key, value] of this.#tx ?? []) {
      if (!key.startsWith(prefix)) continue
      const rest = key.slice(prefix.length)
      if (rest < from || rest >= to) continue
      if (value === null) out.delete(key)
      else out.set(key, value)
    }
    return [...out].map(([key, value]) => ({ key, value }))
  }

  /**
   * Count a guest's content upload (`putContent` batch) against the log's guest limits, in the
   * current window of this service's clock: with the guest facts the log holds in that window (by
   * author time) and the uploads it took in it, per key, per account and for all guests. Uploads are
   * no part of the log, so they never count against facts (replicas could not count them); facts
   * count against uploads. Uploads are counted in memory.
   */
  async #countGuestUpload(log: HostLogState, keyHex: string, guest: { readonly account: string | null }, nowMs: number): Promise<SubmitEntryResult | null> {
    const limits = guestLimitsOf(log.authority.guestLimits)
    const bucket = Math.floor(nowMs / limits.windowMs)
    let w = this.#guestWindows.get(log.genesis.logId)
    if (w === undefined || w.bucket !== bucket || w.windowMs !== limits.windowMs) {
      w = { bucket, windowMs: limits.windowMs, counts: new Map() }
      this.#guestWindows.set(log.genesis.logId, w)
    }
    const facts = new Map<string, number>()
    const from = bucket * limits.windowMs
    const own: number[] = []
    const since = Math.max(0, Math.min(from, nowMs - guestQuotaLookBackMs(limits)))
    for (const row of await this.#scanRange(EntryKeys.guests(log.genesis.logId), logTimeKey(since), logTimeKey(from + limits.windowMs))) {
      const c = decodeRecord<HeldGuestFact>(row.value)
      if (c.key === keyHex) own.push(c.t)
      if (c.t < from) continue
      for (const who of ['log', `key:${c.key}`, ...(c.account !== null ? [`account:${c.account}`] : [])]) facts.set(who, (facts.get(who) ?? 0) + 1)
    }
    // A new key uploads at its newcomer rate too
    const perKey = guestQuotaNewKey(own, nowMs, limits) ? Math.min(limits.perKey, limits.perNewKey) : limits.perKey
    const counted: [string, number][] = [['log', limits.perLog], [`key:${keyHex}`, perKey]]
    if (guest.account !== null) counted.push([`account:${guest.account}`, limits.perAccount])
    for (const [who, max] of counted) {
      if ((w.counts.get(who) ?? 0) + (facts.get(who) ?? 0) >= max) {
        return { ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: who === 'log' ? 'guests' : who, bucket: BigInt(bucket) }
      }
    }
    for (const [who] of counted) w.counts.set(who, (w.counts.get(who) ?? 0) + 1)
    return null
  }

  /** Whether a private log has never heard of `id`, nor lets such keys write: it is told nothing else, whatever it sent. */
  #isStranger(log: HostLogState, id: PrincipalId): boolean {
    return !isOpen(log.genesis) && !log.authority.devices.has(id) && !opensWrites(log.authority)
  }

  /**
   * Whether whoever gave this may hear why it isn't taken: anybody, of an open log; of a private one who shows with it that they are on the log,
   * that they may vote on `on`, or that they hold a group's key (a hidden author's pseudonym).
   */
  async #tells(log: HostLogState, on: string | null, given: GivenSigners | null): Promise<boolean> {
    if (isOpen(log.genesis)) return true
    if (given === null || !given.holds()) return false
    const { outer } = given
    const { head } = outer.entry, by = bytesToHex(head.by) as PrincipalId
    if (head.at === null && 'sealing' in outer.entry) {
      const { group, epoch } = outer.entry.sealing, key = given.keyOf(head.by), listed = log.authority.groups.get(bytesToHex(group))?.pseudonyms.get(epoch)
      return key !== null && listed?.has(pseudonymHash(key)) === true
    }
    return !this.#isStranger(log, by) || (on !== null && await this.#mayVote(log, on, by))
  }

  /**
   * Check one entry for a batch: a refusal, one already sequenced, or one to sequence now. `on`: the domain it votes on.
   * Whoever a policy of that domain ever let vote may write there. Which votes count for which times, and what they come
   * to, is for the replicas.
   */
  async #admitEntry(log: HostLogState, spec: DomainRecord | undefined, on: string | null, given: GivenEntry, batch: Map<string, PendingEntry>, evaluations: Map<number, AuthorityRegisters>): Promise<SubmitEntryResult | PendingEntry> {
    const refuse = (code: 'ENTRY_INVALID' | 'INVALID_SIGNATURE' | 'UNAUTHORIZED' | 'BEFORE_GENESIS' | FamilyRefusal, reason: string): SubmitEntryResult => ({ ok: false, code, reason })
    const signers = await this.#signersOf(log.genesis.logId, given)
    const read = spec === undefined ? { ok: false, code: 'UNKNOWN_DOMAIN', reason: `Domain ${on === null ? '' : 'of the votes on '}${on ?? ''} not found` } as const : this.#readGiven(log.genesis.logId, spec, given, signers)
    if ('ok' in read) return signers?.needsKey() === true ? KEY_NEEDED : await this.#tells(log, on, signers) ? read : STRANGER
    const { row, outer, said, keys } = read, { genesis } = log, { logId, createdAtMs } = genesis, { domain, label } = row
    // A withdrawn entry is never sequenced again, however it is sealed
    if (log.authority.withdrawn.has(domainFactKey(domain, row.id))) return refuse('UNAUTHORIZED', 'FACT_WITHDRAWN: a moderator withdrew this entry')
    // A retry of an entry this log holds is answered with the one it holds, before anything that can
    // change since it was stored (the clock, the author's standing, an epoch's readers, the rate
    // window): an attempt whose answer was lost then settles on the retry, and the author never
    // takes an entry the log holds for refused (and drops it, past the cursor that brought it)
    const inBatch = batch.get(row.copy)
    if (inBatch !== undefined) return inBatch
    const held = await this.#storedCopy(logId, domain, row.copy)
    if (held !== null) return { ok: true, entry: receiptOf(held) }

    if (signers!.needsKey()) return KEY_NEEDED
    if (!await this.#tells(log, on, signers)) return STRANGER
    const signedBy = this.#refusedSigners(log, read, signers!.holds)
    if (signedBy !== null) return signedBy
    // What a vote says is for those who count: also one that says nothing has its place in its voter's chain
    if (on === null && said !== null) {
      const other = familyAdmission(said, genesis)
      if (other !== null) return refuse(other.code, other.reason)
      if (said.wrong !== null) return refuse('ENTRY_INVALID', `ENTRY_VALUE_WRONG:${said.wrong}`)
    }
    const by = bytesToHex(outer.entry.head.by) as PrincipalId, hidden = outer.entry.head.at === null, shown = hidden ? null : row.at
    // Dated before the log existed: every replica refuses it (`before_genesis`). A hidden time is
    // refused by the replicas that open it
    if (shown !== null && shown < createdAtMs) return refuse('BEFORE_GENESIS', `BEFORE_GENESIS: dated ${shown}, before the log was created at ${createdAtMs}`)
    // One dated further ahead than the domain's policy allows is held by replicas until due: the
    // author retries then. A hidden date cannot be checked here; replicas hold it all the same.
    const skew = this.#maxFutureSkewMs(genesis, on ?? domain)
    if (shown !== null && shown > this.#now() + skew) return { ok: false, code: 'FACT_FROM_FUTURE', retryAtMs: shown - skew, reason: `FACT_FROM_FUTURE: dated more than ${skew} ms ahead; retry at ${shown - skew}` }
    if ('sealing' in outer.entry) {
      const { epoch } = outer.entry.sealing, epochs = log.authority.groups.get(label)
      if (epochs?.commitments.has(epoch) !== true) return refuse('UNAUTHORIZED', `Group ${label} has no epoch ${epoch} on the log`)
      // Sealed under a key from before the last change of it
      if (epoch < epochs.minWriteEpoch) return { ok: false, code: 'EPOCH_ROTATION_REQUIRED', group: label, minWriteEpoch: epochs.minWriteEpoch, receivedEpoch: epoch }
      // Sealed under an epoch a reader's `until` passed before the entry's date (a hidden one: before
      // now), it would reach that reader: the writer keeps it queued and seals it again once it has started
      // the group's next epoch (`epochReaderExpired`)
      const judgedAt = shown ?? this.#now()
      if (await this.#epochOver(log, label, epoch, judgedAt, evaluations)) return { ok: false, code: 'EPOCH_EXPIRED', group: label, epoch, reason: `EPOCH_EXPIRED: a reader of ${label}@${epoch} lost read before ${judgedAt}; start the next epoch and seal it again` }
      // Who hides signs as one of the epoch's listed pseudonyms, so holds its key
      if (hidden && !keys.some(([, whole]) => epochs.pseudonyms.get(epoch)?.has(pseudonymHash(whole)) === true)) return refuse('INVALID_SIGNATURE', `ENTRY_PSEUDONYM: its signer is none of the hidden authors of ${label}@${epoch}`)
    }

    // Named senders need write at the entry's date (the authored-order authority fold before
    // it). A key that has not joined is judged by the grants, as replicas judge it from the entry itself
    // (`guestStanding`): on a page open to it its write joins the page (a member's write under its role, no
    // guest budget); where only a topic is open it writes as a guest, counted against the log's guest limits.
    // Either way its execution claims need `decide`.
    let guest: { readonly account: string | null } | undefined
    if (on !== null) {
      if (!await this.#mayVote(log, on, by)) return refuse('UNAUTHORIZED', `Principal ${by.slice(0, 12)} signs nothing for ${on}`)
    } else if (!hidden) {
      // One that takes another over: its importer writes as a member. The command's author is judged as if it
      // wrote here at that time: a member's write, or a guest's counted against the limits
      const taken = said === null || said.takes === null ? null : writingOf(said), writers = [{ by, entry: said }, ...taken === null ? [] : [{ by: taken.by, entry: taken }]]
      const registers = await this.#registersAt(log, row.at, evaluations)
      for (const writer of writers) {
        if (isJoined(registers, writer.by) && this.#writesIn(log, registers, writer.by, row.at, domain)) continue
        const standing = writer.entry !== null ? await this.#guestOf(log, registers, domain, writer.entry) : undefined
        if (standing === undefined) return refuse('UNAUTHORIZED', `Principal ${writer.by.slice(0, 12)} lacks write capability`)
        if (standing.joins === undefined) guest = standing
      }
      // An entry of a public domain says whom it lets in and nothing else that only the authority says
      if (said?.says.some(({ relation }) => relation !== 'source') === true) return refuse('UNAUTHORIZED', 'ENTRY_SAYS: only entries of the authority say anything of the log')
    }

    // A fold may read the content an entry declares, and every reader fetches it from here: so one
    // declaring content the log does not hold in full is refused, never settled (`declaredContent`;
    // a sealed one's declarations stand in clear)
    const absent = await this.#absentContent(logId, contentOf(row))
    if (absent !== null) return { ok: false, code: 'CONTENT_UNAVAILABLE', reason: `CONTENT_UNAVAILABLE: the entry declares content ${absent} the log does not hold; put it first (putContent)` }

    if (guest !== undefined) {
      const refused = await this.#checkGuestQuota(log, row, said!)
      if (refused !== null) return refused
    }

    // At most so many writes in each window, votes aside. A hidden sender is counted by its pseudonym, under
    // the same limit, without the service learning who it is
    if (on === null && genesis.ingressRateLimit !== undefined) {
      const nowMs = this.#now(), windowMs = genesis.ingressRateLimit.windowMs ?? DEFAULT_INGRESS_WINDOW_MS, bucket = Math.floor(nowMs / windowMs)
      // Only the current window counts; earlier events are dropped, so the record stays bounded
      log.ingressEvents = log.ingressEvents.filter(e => Math.floor(e.time / windowMs) === bucket)
      const over = log.ingressEvents.filter(e => e.principal === by).length >= genesis.ingressRateLimit.maxPerWindow
      if (!over) log.ingressEvents.push({ principal: by, eventId: row.copy, time: nowMs })
      this.#put(LogStoreKeys.ingress(logId), log.ingressEvents)
      if (over) return { ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: by, bucket: BigInt(bucket) }
    }

    // A signed-in guest's accepted entry lets it use signals for its sign-in's window
    const signedIn = guest?.account != null ? signedInGuestOf(said!) : null
    if (signedIn !== null) {
      const key = EntryKeys.signedInGuest(logId, by), before = await this.#get<SignedInGuest>(key), next = laterSignedInGuest(before, signedIn)
      if (next !== before) this.#put(key, next)
    }
    const pending: PendingEntry = { pendingIndex: batch.size, row, said, keys }
    batch.set(row.copy, pending)
    if (on !== null && by === this.#voterKey(log).id) await this.#forgot(log, await this.#voterOf(log))
    return pending
  }

  getLatestCheckpoint(logId: string, domain: string, options?: LogReader): Promise<BootCheckpoint | null> {
    return this.#run(async () => {
      await this.#checkDomainRead(await this.#getLog(logId), domain, options?.reader)
      return this.#get<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
    })
  }

  /** `checkpoint` if whoever starts today takes it: they know the log's last step, and take no root under an earlier one. */
  #standing({ authority }: HostLogState, checkpoint: LogCheckpoint | null): LogCheckpoint | null {
    return checkpoint !== null && sameStep(rootNamed(checkpoint.votes)!.under, authority.signers.step) ? checkpoint : null
  }

  /**
   * Keep a checkpoint of a domain's final state, signed by those who sign for the log. The request comes from one of
   * them, or from who may `anchor` the domain: what stands beside the root isn't signed, and somebody else could spoil it. Where
   * it takes more signers than those in it, it waits for the others to offer the same root, and is null until then. The
   * service can't tell whether the cut is final, and no reader asks it to: they check the signatures, and what is there against the root.
   */
  publishCheckpoint(logId: string, request: SignedHostRequest<PublishedCheckpoint>): Promise<BootCheckpoint | null> {
    return this.#run(async () => {
      const log = await this.#getLog(logId), { domain, throughMs, before, votes, state, bundle, picture } = request.body
      if (this.#isStranger(log, idOf(request.signer))) throw new Error('CHECKPOINT_UNAUTHORIZED')
      if (domain !== AUTHORITY_DOMAIN && !log.genesis.domains.some(d => d.domain === domain)) throw new Error(`UNKNOWN_DOMAIN:${String(domain)}`)
      const asked = await this.#checkRequest(log, request, 'publish_checkpoint', null)
      if (!asked.ok) throw new Error(`CHECKPOINT_UNAUTHORIZED:${asked.reason}`)
      const signers = signersOf(logId, log.authority), purpose = rootsList(signers.lists, domain), list = signers.lists.get(purpose)!, by = idOf(request.signer)
      if (!Object.hasOwn(list.signers, by) && !capable(authorityGenesisOf(log.genesis), log.authority, asked.signerHex, 'anchor', domain === AUTHORITY_DOMAIN ? PAGE : `domain:${domain}`, this.#now())) throw new Error('CHECKPOINT_UNAUTHORIZED')
      if (bundle !== undefined) {
        const roots: unknown = bundle.roots, refs: unknown = bundle.refs
        if (!Array.isArray(roots) || !Array.isArray(refs) || roots.length === 0 || roots.length > 256 || refs.length !== roots.length
          || roots.some(r => typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r)) || JSON.stringify(refs).length > 256 * 1024) {
          throw new Error('CHECKPOINT_BUNDLE_INVALID')
        }
        for (const r of roots as string[]) {
          if (((await this.#get<ContentMark>(LogStoreKeys.content(logId, r)))?.[0] ?? 0) === ContentState.NONE) throw new Error('CHECKPOINT_BUNDLE_UNKNOWN: put the bundle as content first')
        }
      }
      if (picture !== undefined && JSON.stringify(picture).length > 4096) throw new Error('CHECKPOINT_PICTURE_INVALID')
      if (state !== null && (typeof state !== 'string' || !/^[0-9a-f]{64}$/u.test(state))) throw new Error('CHECKPOINT_STATE_INVALID')
      if (!Array.isArray(before) || before.length > 2 * MAX_SIGNERS || !before.every(v => Array.isArray(v) && Number.isSafeInteger(v[0]) && v[0] >= 0 && typeof v[1] === 'string' && /^[0-9a-f]{64}$/u.test(v[1]))) throw new Error('CHECKPOINT_VOTES_INVALID')
      const named = Array.isArray(votes) && votes.length <= MAX_SIGNERS ? rootNamed(votes) : null
      if (named === null || !Number.isSafeInteger(throughMs) || throughMs > named.cut.throughMs || named.cut.throughMs > this.#now() + this.#maxFutureSkewMs(log.genesis, domain)) throw new Error('CHECKPOINT_VOTES_INVALID')
      if (state !== null && ((await this.#get<ContentMark>(LogStoreKeys.content(logId, state)))?.[0] ?? 0) < ContentState.WHOLE) throw new Error('CHECKPOINT_STATE_UNKNOWN: put the state first')
      // Each is right for itself; whether they are enough comes after
      // The keys are here: each of these signers has just asked for something, or their votes came before the root
      const offers = EntryKeys.offeredCheckpoints(logId, domain), offered = { ...await this.#get<Readonly<Record<string, LogCheckpoint>>>(offers) }
      const keyOf = await this.#keysOfShown(logId, [...votes, ...Object.values(offered).flatMap(o => o.votes)])
      const { signedBy: { weight, keys }, picture: made } = checkRoot({ ...signers, lists: new Map([[purpose, { ...list, need: 1 }]]) }, domain, votes, keyOf)
      if (picture !== undefined) {
        const root = contentRootOf(picture)
        if (made === null || root !== bytesToHex(made)) throw new Error('CHECKPOINT_PICTURE_INVALID')
        if (((await this.#get<ContentMark>(LogStoreKeys.content(logId, root)))?.[0] ?? 0) === ContentState.NONE) throw new Error('CHECKPOINT_PICTURE_UNKNOWN: put the picture as content first')
      }
      let cp: LogCheckpoint = { domain, throughMs, before, votes, ...(bundle ? { bundle } : {}), ...(picture ? { picture } : {}) }
      if (weight < list.need) {
        const others = Object.values(offered).filter(o => { const root = rootNamed(o.votes)!; return sameStep(root.under, named.under) && root.stateRoot === named.stateRoot && root.cut.throughMs === named.cut.throughMs && root.cut.authorityMs === named.cut.authorityMs })
        const all = new Map([...others.flatMap(o => o.votes), ...votes].map(vote => [bytesToHex(vote.head.by), vote]))
        if ([...all.keys()].reduce((sum, key) => sum + (list.signers[key]?.weight ?? 0), 0) < list.need) {
          // One of each signer: the next takes its place, with the content it names
          const [first] = Object.keys(keys)
          offered[first!] = cp
          this.#put(offers, offered)
          await this.#nameContent(logId, contentNamer.offered(domain, first!), [...bundle?.roots ?? [], ...(state === null ? [] : [state]), ...(picture === undefined ? [] : [contentRootOf(picture)])])
          return null
        }
        // The picture that enough of them name, whoever of them brought it
        const { picture: _, ...rest } = cp, agreed = checkRoot(signers, domain, [...all.values()], keyOf).picture
        const shown = agreed === null ? undefined : [picture, ...others.map(o => o.picture)].find(p => p !== undefined && contentRootOf(p) === bytesToHex(agreed))
        cp = { ...rest, votes: [...all.values()], ...(shown ? { picture: shown } : {}) }
      }
      const key = EntryKeys.checkpoint(logId, domain), prev = await this.#get<LogCheckpoint>(key)
      const names = [...bundle?.roots ?? [], ...(cp.picture === undefined ? [] : [contentRootOf(cp.picture)])]
      if (names.length > 0) await this.#nameContent(logId, contentNamer.checkpoint(domain, throughMs), names)
      if (this.#standing(log, prev) === null || throughMs >= prev!.throughMs) {
        this.#put(key, cp)
        await this.#nameContent(logId, contentNamer.state(domain), state === null ? [] : [state])
        await this.#forgetHidden(log, domain, 0)
        const outdated = EntryKeys.outdatedCheckpoint(logId, domain)
        if ((await this.#get<number>(outdated)) !== null) {
          this.#del(outdated)
          await this.#dropCheckpoints(logId, domain, throughMs)
        }
        if (domain !== AUTHORITY_DOMAIN && prev && throughMs > prev.throughMs) await this.#pruneBehindCheckpoint(log, domain, prev)
      }
      const over = Object.keys(offered).filter(signer => offered[signer]!.throughMs <= throughMs)
      if (over.length > 0) {
        for (const signer of over) { delete offered[signer]; await this.#nameContent(logId, contentNamer.offered(domain, signer), []) }
        if (Object.keys(offered).length === 0) this.#del(offers)
        else this.#put(offers, offered)
      }
      return cp
    })
  }

  /** Check a read of `domain`: open to anybody (`isOpen`), or a signed `read` request by a reader of the log. */
  async #checkDomainRead(log: HostLogState, domain: string, reader: SignedHostRequest<null> | undefined): Promise<DomainRecord> {
    const spec = genesisRecordOf(log.genesis, domain)
    if (spec === undefined ? !isOpen(log.genesis) : !isOpen(log.genesis, domain)) {
      if (reader === undefined) throw new Error('PULL_UNAUTHORIZED')
      const checked = await this.#checkRequest(log, reader, 'read', 'read')
      if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
    }
    // Which domains a private log has is its readers' to know
    if (spec === undefined) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
    return spec
  }

  /**
   * A page of a domain's entries after `cursor` ('' from the start; `next` of the last page or of
   * `boot`), with the votes held after `votesAfter`. Cursors are the service's own:
   * they page, they order nothing.
   */
  async #pullAfterPage(
    log: HostLogState,
    domain: string,
    cursor: string,
    options: {
      readonly votesAfter?: string
      readonly have?: readonly string[]
      readonly limit?: number
    } | undefined,
    committedOnly: boolean,
  ): Promise<PullAfterResponse> {
    if (typeof cursor !== 'string' || !['undefined', 'string'].includes(typeof options?.votesAfter)) throw new Error('PULL_CURSOR_INVALID')
    const limit = Math.max(1, Math.min(PULL_PAGE_ENTRIES, Math.floor(options?.limit ?? PULL_PAGE_ENTRIES)))
    const [page, votes] = await readTogether(
      this.#entryPage(log, domain, cursor, limit, committedOnly),
      this.#votePage(log, domain, options?.votesAfter, limit, committedOnly),
    )
    const have = haveOf(options?.have), rest = (rows: readonly StoredLogEntry[]) => have.size === 0 ? rows : rows.map(row => have.has(row.copy) ? withoutBytes(row) : row)
    const entries = rest(page.entries), votesLeft = rest(votes.entries)
    const keys = await this.#keysBesides(log, [{ after: cursor, rows: entries }, { after: options?.votesAfter, rows: votesLeft }])
    return { entries, votes: votesLeft, keys, more: page.more || votes.more, next: page.next, nextVotes: votes.next, ...(log.restored ? { restored: log.store } : {}) }
  }

  /** The votes on `domain` after a cursor of their own. Nothing is read where nobody was asked for them, or nobody ever votes. */
  #votePage(log: HostLogState, domain: string, cursor: string | undefined, limit: number, committedOnly: boolean): Promise<{ entries: StoredLogEntry[]; more: boolean; next: string }> {
    if (cursor === undefined || (log.authority.domainFinality.get(domain) ?? []).length === 0) return Promise.resolve({ entries: [], more: false, next: cursor ?? '' })
    return this.#entryPage(log, votesDomain(domain), cursor, limit, committedOnly)
  }

  pullAfter(
    logId: string,
    domain: string,
    cursor: string,
    options?: LogReader & {
      /** The cursor of the votes on the domain (`nextVotes` of the last page), '' from the first; absent: none are given. */
      readonly votesAfter?: string
      /** Copies the asker handed in itself, at most `PULL_HAVE_MAX`: of these the page has the row, without `entry`. */
      readonly have?: readonly string[]
      readonly limit?: number
    },
  ): Promise<PullAfterResponse> {
    if (options?.reader === undefined) {
      return (async () => {
        await this.#awaitCommitted()
        let log = this.#logs.get(logId)
        if (log === undefined || log.deleted) log = await this.#run(() => this.#getLog(logId))
        await this.#checkDomainRead(log, domain, undefined)
        return this.#pullAfterPage(log, domain, cursor, options, true)
      })()
    }
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      await this.#checkDomainRead(log, domain, options?.reader)
      return this.#pullAfterPage(log, domain, cursor, options, false)
    })
  }

  // --- Certificates of the `settled-sequence` lane (docs/SOVEREIGN_DOMAINS.md §3): stored and relayed ---

  /**
   * Keep and relay certificates of `domain`'s batches, given by anyone: each must be valid by the
   * domain's own verifier under a binding the authority states, and not be dated past that binding's
   * future skew. Two different batches at one height under one step are both kept (evidence); a third is refused.
   * `accepted` counts those kept or held already. `lacks` is the lowest height whose batch the ones
   * given here go on from and this service does not hold; null if there is none.
   */
  putCertificates(logId: string, domain: string, certificates: readonly PackedCertificate[]): Promise<{ readonly accepted: number; readonly lacks: number | null; readonly rejected: readonly { readonly index: number; readonly reason: string }[] }> {
    return this.#run(async () => {
      if (!Array.isArray(certificates) || certificates.length > PUT_CERTIFICATES_BATCH) throw new Error(`CERTIFICATES_BATCH_INVALID: at most ${PUT_CERTIFICATES_BATCH} certificates`)
      const log = await this.#getLog(logId)
      const segments = this.#laneSegmentsOf(log, domain)
      const telling = isOpen(log.genesis)
      if (segments === null && telling) throw new Error(`DOMAIN_LANE_AUTHORED: ${domain} settles no batches`)
      const accepted: PackedCertificate[] = []
      const rejected: { index: number; reason: string }[] = []
      for (const [index, packed] of (certificates as readonly PackedCertificate[]).entries()) {
        const reason = segments === null ? 'CERTIFICATE_UNVERIFIED' : await this.#putCertificate(log, domain, segments, packed)
        if (reason === null) accepted.push(packed)
        // Anybody may bring one, so of a private log the answer tells nothing but that
        else rejected.push({ index, reason: telling ? reason : 'CERTIFICATE_UNVERIFIED' })
      }
      let lacks: number | null = null
      for (const { height, prev } of accepted) {
        if (height > 1 && height - 1 < (lacks ?? height) && (await this.#getBytes(EntryKeys.certificate(logId, domain, height - 1, prev))) === null) lacks = height - 1
      }
      return { accepted: accepted.length, rejected, lacks }
    })
  }

  /** Null where the domain settles no batches, or there is none of this name. */
  #laneSegmentsOf(log: HostLogState, domain: string): readonly LaneSegment[] | null {
    const segments = laneSegments(log.authority.domainFinality.get(domain) ?? [])
    return segments.some(s => s.lane === 'settled-sequence') ? segments : null
  }

  async #putCertificate(log: HostLogState, domain: string, segments: readonly LaneSegment[], packed: PackedCertificate): Promise<string | null> {
    const { logId } = log.genesis
    let c: SequenceCertificate
    try { c = unpackCertificate(logId, domain, packed) } catch { return 'CERTIFICATE_INVALID' }
    const { height, prev, step } = c.batch, digest = sequenceBatchDigest(logId, domain, c.batch)
    const key = EntryKeys.certificate(logId, domain, height, digest)
    if ((await this.#getBytes(key)) !== null) return null
    const lanes = new SessionLanes({ logId, onReady: () => undefined, loadBody: ref => this.#verifierBody(ref) })
    const bindings = lanes.bindings(segments, (name, position) => registryAt(log.authority, name, Math.max(position, GENESIS_POSITION)))
    const skew = Math.max(0, ...bindings.map(b => b.policy.maxFutureSkewMs))
    if (c.batch.atMs > this.#now() + skew) return 'CERTIFICATE_FROM_FUTURE'
    // The verifier alone says whose certificate it is: the service holds no rule of its own
    if ((await lanes.runtime.take(c, bindings)) !== 'added') return 'CERTIFICATE_UNVERIFIED'
    if (!(await this.#noteCertificate(EntryKeys.certificateSlot(logId, domain, step.hash, height), logId, domain, key))) return 'CERTIFICATE_HEIGHT_FULL'
    this.#put(key, packCertificate(c))
    // One that goes on from another step's batch is the first of its own, whichever of the two came sooner
    const below = height === 1 ? null : await this.#get<PackedCertificate>(EntryKeys.certificate(logId, domain, height - 1, prev))
    const firsts = height === 1 || (below !== null && !sameStep(below.step, step)) ? [{ key, step }] : []
    for (const row of await this.#scan(`${EntryKeys.certificates(logId, domain)}${logTimeKey(height + 1)}-`)) {
      const above = decodeRecord<PackedCertificate>(row.value)
      if (above.prev === digest && !sameStep(above.step, step)) firsts.push({ key: row.key, step: above.step })
    }
    for (const first of firsts) await this.#noteCertificate(EntryKeys.certificateFirsts(logId, domain, first.step.hash), logId, domain, first.key)
    const tipKey = EntryKeys.certificateTip(logId, domain), tip = await this.#get<CertificateTip>(tipKey), last = bindings.at(-1)!.step
    const later = tip !== null && sameStep(tip.step, step) ? height > tip.height : sameStep(step, last) || tip === null || (!sameStep(tip.step, last) && height > tip.height)
    if (later) this.#put(tipKey, { height, head: digest, step } satisfies CertificateTip)
    this.#appended.add(logId)
    this.#announce(logId).votes = true
    await this.#forgetHidden(log, domain, c.batch.height)
    return null
  }

  /** Note a certificate where at most one may be; false if two are there. The second makes both evidence. */
  async #noteCertificate(at: string, logId: string, domain: string, key: string): Promise<boolean> {
    const keys = (await this.#get<readonly string[]>(at)) ?? [], own = key.slice(EntryKeys.certificates(logId, domain).length)
    if (keys.includes(own)) return true
    if (keys.length >= 2) return false
    this.#put(at, [...keys, own])
    if (keys.length === 1) for (const k of [...keys, own]) this.#put(EntryKeys.contested(logId, domain) + k, 1)
    return true
  }

  async #verifierBody(ref: string): Promise<Uint8Array> {
    const bytes = await readBlobDag(this.#cas, parseCasRef(ref), 'public', { maxBytes: MAX_VERIFIER_BODY_BYTES }).catch(() => null)
    if (bytes === null) throw new Error(`FINALITY_PROGRAM_UNAVAILABLE: ${ref}`)
    return bytes
  }

  /**
   * `domain`'s certificates above `height`, by height, with those that contradict one another. A
   * height is all a reader names: it goes on from its own chain, with any service holding the log. If it can't
   * reach `tip` from there, the chain branched off below, and the reader asks again from further down (`SequenceRuntime.lacks`).
   */
  certificatesAfter(
    logId: string,
    domain: string,
    height: number,
    options?: LogReader,
  ): Promise<CertificatePage> {
    return this.#run(async () => {
      if (!Number.isSafeInteger(height) || height < 0) throw new Error('CERTIFICATE_HEIGHT_INVALID')
      const log = await this.#getLog(logId)
      await this.#checkDomainRead(log, domain, options?.reader)
      const prefix = EntryKeys.certificates(logId, domain)
      const certificates: PackedCertificate[] = [], evidence: PackedCertificate[] = []
      let size = 0, more = false
      for await (const row of this.store.iteratePrefix(prefix, { after: `${prefix}${logTimeKey(height)}-~`, limit: PULL_PAGE_ENTRIES + 1 })) {
        if (certificates.length >= PULL_PAGE_ENTRIES || (certificates.length > 0 && size + row.value.length > LOG_BATCH_BYTES)) { more = true; break }
        certificates.push(decodeRecord<PackedCertificate>(row.value))
        size += row.value.length
      }
      const contested = EntryKeys.contested(logId, domain)
      for await (const row of this.store.iteratePrefix(contested, { limit: MAX_EVIDENCE_CERTIFICATES })) {
        const held = await this.#get<PackedCertificate>(prefix + row.key.slice(contested.length))
        if (held) evidence.push(held)
      }
      const tip = await this.#get<CertificateTip>(EntryKeys.certificateTip(logId, domain))
      return { certificates, evidence, more, tip: tip === null ? null : { height: tip.height, head: tip.head } }
    })
  }

  /**
   * The settlement policies of every binding `domain` ever had, latest first. Not the latest alone: the
   * voters a rotation replaces still close what lies before it, and replicas may refuse the
   * rotation itself as late, which this service does not judge.
   */
  #policiesOf(log: HostLogState, domain: string): readonly ResolvedSettlement[] {
    return (log.authority.domainFinality.get(domain) ?? []).flatMap(b => resolveSettlement(b.verifier.policy) ?? []).reverse()
  }

  /** The policy this service votes on `domain` by: the latest that names its key, if any does. */
  #dutyPolicy(log: HostLogState, domain: string): ResolvedSettlement | null {
    return this.#policiesOf(log, domain).find(p => p.keys.includes(this.identity.id)) ?? null
  }

  /**
   * Whether `signer` may vote on a domain under `policy`: a key it names, or a holder of
   * one of its roles at some authority state of the log (replicas decide for which times it counts).
   */
  async #maySign(log: HostLogState, policy: ResolvedSettlement, signer: PrincipalId): Promise<boolean> {
    if (policy.keys.includes(signer)) return true
    if (policy.roles.length === 0) return false
    const fold = await this.#authorityFold(log)
    const known = fold.signers.get(signer)
    if (known !== undefined) return known
    const genesis = authorityGenesisOf(log.genesis)
    const holds = (r: AuthorityRegisters) => signsAs(genesis, r, signer, policy.roles)
    const result = holds(AuthorityRegisters.initial(genesis)) || fold.registers.some(holds)
    if (fold.signers.size < 4096) fold.signers.set(signer, result)
    return result
  }

  /**
   * The key this service votes with in a log: its own, or the latest that a step of the signers put in its place. Such a key
   * comes of its own and of the step after which it was asked for (`#askForKey`), so nothing about it has to be kept.
   */
  #voterKey(log: HostLogState): LogPrincipalIdentity {
    const { signers, signerSteps } = log.authority, { step } = signers
    if (log.voter?.under === step.hash) return log.voter.key
    if (!this.#named(log, this.identity.id)) for (let number = step.number; number > 0; number--) {
      const key = this.#keyAfter(log, number === 1 ? NO_STEP.hash : signerSteps.get(String(number - 1))!.hash)
      if (this.#named(log, key.id)) return key
    }
    return this.identity
  }

  /** Whether the lists of the log's signers name a key, or it counts the days. */
  #named({ authority: { signers, signerLists } }: HostLogState, id: PrincipalId): boolean {
    return signers.by === id || [...signerLists.values()].some(list => id in list.signers)
  }

  #keyAfter(log: HostLogState, step: string): LogPrincipalIdentity {
    return createLogIdentity({ signingSeed: hkdfSha256(this.identity.signingSeed, hexToBytes(step), utf8(`chronolog/service-voter ${log.genesis.logId}`), 32) })
  }

  /**
   * Whom this service votes as in a log. A key votes on only where its journal and the log agree: what it signed last is
   * here, or was on its way when the service stopped, and is stored now. Anything else means that it may have said what nobody
   * here knows, and two votes after the same one are a lie: then it signs no other (`ProtocolStepJournal.lost`).
   */
  async #voterOf(log: HostLogState): Promise<Voter> {
    const { genesis } = log, under = log.authority.signers.step.hash
    if (log.voter?.under === under) return log.voter
    const key = this.#voterKey(log)
    if (log.voter?.key.id === key.id) return log.voter = { ...log.voter, under }
    // Its own key is new in a log that began here. Another one got its journal when it was asked for
    const known = key.id !== this.identity.id || log.restored, voter: Voter = { under, key, journal: await this.#journalOf(genesis.logId, key, known) }
    for (const { domain, signs } of this.#votedDomains(log)) {
      if (signs === null || voter.journal.lost) continue
      const votes = votesRecord(genesisRecordOf(genesis, domain)!), last = await voter.journal.last(domain, 'entry')
      const held = async (id: string | null) => (id === null ? !known || (await this.#ownVotes(genesis, domain, [key])).length === 0 : await this.#storedCopy(genesis.logId, votes.domain, id) !== null)
      if (await held(last?.id ?? null)) continue
      const read = last === null ? null : entryRow(genesis.logId, votes, last.bytes), entry = last === null ? null : decodeEntry(last.bytes), said = read === null ? null : voteOf({ ...entry!, id: read.outer.id })
      if (said === null || !await held(said.after)) { await this.#forgot(log, voter); continue }
      const duty = await this.#dutyOf(log, domain, key)
      await this.#storeEntry(genesis.logId, { row: read!.row, said: null, keys: [[KEY_SCHEME, key.publicKey]] }, this.#maxFutureSkewMs(genesis, domain))
      this.#put(EntryKeys.duty(genesis.logId, domain), { ...duty, closed: Math.max(duty.closed, said.closed ?? -1) } satisfies VoteDuty)
    }
    return log.voter = voter
  }

  #journalOf(logId: string, key: LogPrincipalIdentity, known: boolean): Promise<ProtocolStepJournal> {
    return ProtocolStepJournal.openOrBegin({ store: this.#voteStore, logId, signer: key.publicKeyHex, owner: bytesToHex(crypto.getRandomValues(new Uint8Array(16))) }, known)
  }

  /** The votes on `domain` by these keys of this service. */
  async #ownVotes(genesis: DomainLogGenesis, domain: string, keys: readonly LogPrincipalIdentity[]): Promise<Vote[]> {
    const ids = new Set(keys.map(key => key.id)), rows = await this.#scan(EntryKeys.entries(genesis.logId, votesDomain(domain)))
    return rows.flatMap(({ value }) => {
      const { entry } = decodeRecord<StoredLogEntry>(value), outer = entry === undefined ? null : outerEntry(entry)
      return outer === null || 'sealing' in outer.entry || !ids.has(bytesToHex(outer.entry.head.by) as PrincipalId) ? [] : voteOf({ id: outer.id, ...outer.entry }) ?? []
    })
  }

  /** This key voted elsewhere, or this store was set back: the key signs no more here, and more of the log can be somewhere. */
  async #forgot(log: HostLogState, { journal }: Voter): Promise<void> {
    await journal.lose()
    if (!log.restored) { log.restored = true; this.#saveMeta(log) }
  }

  /**
   * Ask the log's signers for another key in place of the one that signs no more: an ordinary change of who signs. The
   * first device of the owner that hears of it says yes by itself (docs/AUTHORITY_MODEL.md §2.11).
   */
  async #askForKey(log: HostLogState, { key }: Voter): Promise<void> {
    const { signers: { step: { number, hash } }, signersAsks, timeMs } = log.authority, { logId } = log.genesis
    if (!this.#named(log, key.id) || [...signersAsks.values()].some(ask => ask.author === key.id && ask.after === number)) return
    const next = this.#keyAfter(log, hash)
    await this.#journalOf(logId, next, false)
    await this.#submitAuthorityEntry(logId, createAuthorityEntry({ logId, author: key, authorTimeMs: Math.max(this.#now(), timeMs), assertions: [{ relation: 'signers_ask', changes: [{ service: key.id, with: next.id }], step: { number, hash } }] }))
  }

  /** What `key` owes on a domain. One that begins in a log with a past goes on from where this service's keys before it closed. */
  async #dutyOf(log: HostLogState, domain: string, key: LogPrincipalIdentity): Promise<VoteDuty> {
    const { genesis, authority: { signerSteps } } = log, held = await this.#get<VoteDuty>(EntryKeys.duty(genesis.logId, domain))
    if (held?.by === key.id) return held
    const keys = held === null && !log.restored ? [] : [this.identity, ...[NO_STEP.hash, ...[...signerSteps.values()].map(s => s.hash)].map(hash => this.#keyAfter(log, hash))]
    if (keys.length === 0) return { ...NO_DUTY, by: key.id }
    const votes = await this.#ownVotes(genesis, domain, keys)
    return { ...NO_DUTY, by: key.id, closed: votes.reduce((at, v) => Math.max(at, v.closed ?? -1), -1), sinceMs: this.#now() }
  }

  /** Whether this service has something to sign for the log: any of its domains, or perhaps the days of a change of who signs. */
  #signsFor(log: HostLogState): boolean {
    return log.authority.signersAsks.size > 0 || [AUTHORITY_DOMAIN, ...log.genesis.domains.map(d => d.domain)].some(d => this.#dutyPolicy(log, d) !== null)
  }

  /** Run the voting duty of a log this service votes in, after `delayMs` (an earlier run wins). */
  #scheduleVote(logId: string, delayMs: number): void {
    if (!this.#autoVote) return
    const log = this.#logs.get(logId)
    if (log === undefined || log.deleted || !this.#signsFor(log)) return
    this.#wakeVote(logId, delayMs)
  }

  /** What an earlier service on this store still owed is given when due, with no write and nobody opening the log. */
  #resumeVotes(): Promise<void> {
    return this.#run(async () => {
      for (const row of await this.#scan(EntryKeys.owed)) this.#wakeVote(row.key.slice(EntryKeys.owed.length), decodeRecord<number>(row.value) - this.#now())
      for (const key of await this.#keys(EntryKeys.newsOwed)) this.#telling.add(key.slice(EntryKeys.newsOwed.length))
      this.#tellSoon()
    })
  }

  #tellSoon(): void {
    const logs = [...this.#telling]
    this.#telling.clear()
    if (this.#autoVote && logs.length > 0) queueMicrotask(() => { for (const logId of logs) void this.tell(logId).catch(() => { perfCount('service.news.failed') }) })
  }

  #wakeVote(logId: string, delayMs: number): void {
    const at = this.#now() + Math.max(0, delayMs)
    const pending = this.#voteTimers.get(logId)
    if (pending !== undefined && pending.at <= at) return
    if (pending !== undefined) clearTimeout(pending.timer)
    const timer = setTimeout(() => {
      this.#voteTimers.delete(logId)
      void this.vote(logId).catch(() => undefined)
    }, Math.min(Math.max(0, delayMs), 0x7fffffff)) // the longest a timer takes; the run then sets the next
    ;(timer as { unref?: () => void }).unref?.()
    this.#voteTimers.set(logId, { at, timer })
  }

  /**
   * This service's duty as a voter (only in domains whose policy names its key): list the entries it
   * holds and has not listed, at most once per `intervalMs` and only when something changed, and give
   * one closing vote `slackMs` after the last entry it listed. A domain with no writes of its own is
   * closed past those of the others, also while they go on. Entries dated ahead of its clock wait
   * until due. Runs by itself after writes unless `autoVote` is off; given no log, it runs for every
   * log loaded. Returns the votes it gave; `nextVoteAt` then says when to run it again.
   */
  vote(logId?: string): Promise<readonly ServiceVote[]> {
    return this.#run(async () => {
      const given: ServiceVote[] = []
      const logs = logId !== undefined ? [logId] : [...this.#logs.keys()]
      for (const id of logs) {
        const log = await this.#getLog(id)
        let nextAt: number | null = null
        const owes = (at: number | null) => { if (at !== null) nextAt = nextAt === null ? at : Math.min(nextAt, at) }
        const all = this.#votedDomains(log), voter = all.length > 0 || log.authority.signersAsks.size > 0 ? await this.#voterOf(log) : null
        if (voter?.journal.lost) await this.#askForKey(log, voter)
        const domains = voter === null || voter.journal.lost ? [] : all
        // How far back a write can still wait to be closed past
        const longestMs = Math.max(0, ...domains.map(d => Math.max(d.windowMs, d.signs?.slackMs ?? 0)))
        for (const { domain, signs } of domains) {
          if (signs === null) owes(await this.#watchDomain(log, voter!, domain, longestMs))
          else owes(await this.#voteOn(log, voter!, domain, signs, longestMs, given))
        }
        // Every domain it votes on is closed past the writes of all: an application domain's cut is
        // bounded by the authority domain's, which may be quiet
        if (domains.length > 0) owes(await this.#closeDomains(log, voter!, domains, longestMs, given))
        if (voter?.journal.lost === false) owes(await this.#countDays(log, voter))
        // Kept with the log: a host may build a service for one call
        if ((await this.#get<number>(EntryKeys.nextVote(id))) !== nextAt) {
          if (nextAt === null) this.#del(EntryKeys.nextVote(id)); else this.#put(EntryKeys.nextVote(id), nextAt)
        }
        if (nextAt !== null) {
          const delay = nextAt - this.#now()
          queueMicrotask(() => this.#scheduleVote(id, delay))
        }
      }
      return given
    })
  }

  /**
   * When the last `vote` run of `logId` found the next vote due (service clock), or null: nothing
   * is owed until a write. For a host that turned `autoVote` off and wakes itself.
   */
  nextVoteAt(logId: string): Promise<number | null> {
    return this.#run(() => this.#get<number>(EntryKeys.nextVote(logId)))
  }

  /** The log's domains whose writes this service's votes must close: none when it votes on no domain. */
  #votedDomains(log: HostLogState): readonly VotedDomain[] {
    const domains = [AUTHORITY_DOMAIN, ...log.genesis.domains.map(d => d.domain)].flatMap((domain): VotedDomain[] => {
      const signs = this.#dutyPolicy(log, domain)
      // A batch settles a fact only once the authority is final past it: a lane's fact asks for that at once
      if (isSequencePolicy(domainFinalityAt(log.authority, domain, Number.MAX_SAFE_INTEGER)?.policy)) return [{ domain, windowMs: 0, signs }]
      const policies = this.#policiesOf(log, domain)
      return policies.length === 0 ? [] : [{ domain, windowMs: Math.max(...policies.map(p => p.slackMs)), signs }]
    })
    return domains.some(d => d.signs !== null) ? domains : []
  }

  /** Mark the writes of a domain others vote on, or that settles in batches: the authority's cut bounds its cut too. */
  async #watchDomain(log: HostLogState, { key: by }: Voter, domain: string, longestMs: number): Promise<number | null> {
    const now = this.#now(), key = EntryKeys.duty(log.genesis.logId, domain), prefix = EntryKeys.entries(log.genesis.logId, domain)
    const duty = await this.#dutyOf(log, domain, by)
    let cursor = duty.cursor
    const times: number[] = [], deferred: Listed[] = [], after = prefix + cursor.slice(1)
    // As with its own (`#voteOn`), an entry dated ahead waits, so it holds back no other
    const reach = (c: Listed) => { if (c[1] !== null && c[1] > now) deferred.push(c); else times.push(c[1] ?? now) }
    duty.deferred.forEach(reach)
    // The first run on a log that others had written to for long takes it in parts, one per call
    let read = 0, more = false
    for await (const row of this.store.iteratePrefix(prefix, { after })) {
      if (row.key <= after) continue
      if (++read > WATCH_RUN_ENTRIES) { more = true; break }
      const entry = decodeRecord<StoredLogEntry>(row.value)
      reach([entry.id, shownAuthorTime(entry)])
      cursor = `s${row.key.slice(prefix.length)}`
    }
    if (cursor !== duty.cursor || times.length > 0) this.#put(key, { ...duty, cursor, deferred, marks: markWrites(duty.marks ?? [], times, longestMs, now) } satisfies VoteDuty)
    return more ? now : deferred.length === 0 ? null : deferred.reduce((at, c) => Math.min(at, c[1]!), Infinity)
  }

  /**
   * Close every domain this service votes on past each marked write, once the window of the write's domain
   * and the voted domain's own have passed: a vote closes up to `slackMs` before itself, so one given when
   * only a shorter window had passed would leave it before the write. A domain gets no second vote within
   * its `intervalMs`: closing waits, and the vote that then lists new writes serves for both. Returns when
   * the next is owed (null: nothing is).
   */
  async #closeDomains(log: HostLogState, voter: Voter, domains: readonly VotedDomain[], longestMs: number, given: ServiceVote[]): Promise<number | null> {
    const logId = log.genesis.logId
    const now = this.#now()
    const held: (VotedDomain & { readonly duty: VoteDuty; readonly marks: readonly number[] })[] = []
    const lastAt = async (domain: string) => (await voter.journal.last(domain, 'entry'))?.n ?? null
    for (const d of domains) {
      const duty = await this.#dutyOf(log, d.domain, voter.key)
      held.push({ ...d, duty, marks: duty.marks ?? [] })
    }
    let nextAt: number | null = null, authority: number | null = null
    const closings: number[] = [], next = new Map<string, VoteDuty>()
    for (const { domain, signs, duty } of held) {
      if (signs === null) continue
      const { slackMs, intervalMs } = signs
      const before = await lastAt(domain)
      let { closed } = duty, closeThrough = Number.NEGATIVE_INFINITY, closeAt = Infinity
      for (const other of held) for (const t of domain === AUTHORITY_DOMAIN && other.duty.lateMs !== undefined ? [...other.marks, other.duty.lateMs] : other.marks) {
        const at = t + Math.max(slackMs, other.windowMs)
        if (at <= now) closeThrough = Math.max(closeThrough, t)
        else closeAt = Math.min(closeAt, at)
      }
      if (closed < closeThrough) {
        // Too soon after its last vote: the next one, which lists what is new, closes too
        if (now < closesFrom(duty, signs)) closeAt = Math.min(closeAt, closesFrom(duty, signs))
        else if (before !== null && now < before + intervalMs) closeAt = now
        else {
          const said = await this.#say(log, voter, domain, signs, duty, [], true, given)
          next.set(domain, said)
          closed = said.closed
        }
      }
      const lastAtMs = next.has(domain) ? await lastAt(domain) : before
      if (Number.isFinite(closeAt)) nextAt = Math.min(nextAt ?? Infinity, lastAtMs === null ? closeAt : Math.max(closeAt, lastAtMs + intervalMs))
      closings.push(closed)
      if (domain === AUTHORITY_DOMAIN) authority = closed
    }
    for (const { domain, duty, marks } of held) {
      // A mark every window has passed goes once every domain this service votes on is closed past it
      const open = marks.filter(t => t + longestMs > now || closings.some(closed => closed < t))
      const { lateMs, ...kept } = next.get(domain) ?? duty
      const late = lateMs !== undefined && authority !== null && authority < lateMs
      if (next.has(domain) || open.length !== marks.length || late !== (lateMs !== undefined)) {
        this.#put(EntryKeys.duty(logId, domain), { ...kept, marks: open, ...(late ? { lateMs } : {}) } satisfies VoteDuty)
      }
    }
    return nextAt
  }

  /**
   * Where the log has this service count the days of what one key alone asks for (`signerChange`): its word once
   * they are over, for one change after each list. It counts by its own clock from when it saw a key behind the change,
   * since anybody can date an entry back. Returns when the next is due.
   */
  async #countDays(log: HostLogState, { key: by }: Voter): Promise<number | null> {
    const logId = log.genesis.logId, key = EntryKeys.counted(logId), { signers, signersAsks } = log.authority, now = this.#now()
    const had = (await this.#get<CountedDays>(key)) ?? { seen: {}, signed: null }
    if (signers.by !== by.id || (signersAsks.size === 0 && Object.keys(had.seen).length === 0)) return null
    const seen: CountedDays['seen'] = Object.fromEntries([...signersAsks].flatMap(([id, { since, after }]) => (since === null || after !== signers.step.number ? [] : [[id, had.seen[id]?.since === since ? had.seen[id] : { since, at: Math.max(now, since) }]])))
    const due = Object.entries(seen).filter(([, s]) => s.refused !== true).map(([id, { at }]) => ({ id, from: at, to: at + signers.waitMs })).sort((a, b) => a.to - b.to || (a.id < b.id ? -1 : 1))
    const { number, hash } = signers.step, first = had.signed === hash ? undefined : due[0]
    this.#put(key, { seen, signed: had.signed } satisfies CountedDays)
    if (first === undefined) return null
    if (first.to > now) return first.to
    const word = createAuthorityEntry({ logId, author: by, authorTimeMs: Math.max(now, log.authority.timeMs), assertions: [{ relation: 'signers_say', ask: first.id, word: { from: first.from, to: first.to }, step: { number, hash } }] })
    const taken = await this.#submitAuthorityEntry(logId, word)
    this.#put(key, (taken.ok ? { seen, signed: hash } : { seen: { ...seen, [first.id]: { ...seen[first.id]!, refused: true } }, signed: had.signed }) satisfies CountedDays)
    // After a step nothing waits, after a refusal perhaps something else does
    return now
  }

  /** Give the votes this service owes on one domain now; when it next owes something (null: nothing pending). */
  async #voteOn(log: HostLogState, voter: Voter, domain: string, policy: ResolvedSettlement, longestMs: number, given: ServiceVote[]): Promise<number | null> {
    const logId = log.genesis.logId
    const now = this.#now()
    const dutyKey = EntryKeys.duty(logId, domain)
    const duty = await this.#dutyOf(log, domain, voter.key), last = await voter.journal.last(domain, 'entry')
    const nextFree = last === null ? now : last.n + policy.intervalMs
    const reached: Listed[] = [], deferred: Listed[] = []
    for (const c of duty.deferred) (c[1] !== null && c[1] > now ? deferred : reached).push(c)
    let cursor = duty.cursor
    const prefix = EntryKeys.entries(logId, domain)
    const after = prefix + cursor.slice(1)
    let pendingNew = false
    for await (const row of this.store.iteratePrefix(prefix, { after })) {
      if (row.key <= after) continue
      if (now < nextFree || reached.length >= VOTE_RUN_ENTRIES) { pendingNew = true; break }
      const entry = decodeRecord<StoredLogEntry>(row.value), shown = shownAuthorTime(entry)
      ;(shown !== null && shown > now ? deferred : reached).push([entry.copy, shown])
      cursor = `s${row.key.slice(prefix.length)}`
    }
    // When this voter next owes a vote, from `from` on (null: nothing pending)
    const nextDue = (from: number, more: boolean, closeAt: number | null, held: readonly Listed[]): number | null => {
      const wants = [...(more ? [from] : []), ...(closeAt !== null ? [Math.max(from, closeAt)] : []),
        ...held.flatMap(c => c[1] === null ? [] : [Math.max(from, c[1])])]
      return wants.length === 0 ? null : Math.min(...wants)
    }
    // Too soon after its last vote: nothing changes until `nextFree`
    if (now < nextFree) return nextDue(nextFree, pendingNew || reached.length > 0, duty.closeAtMs, duty.deferred)
    const closing = duty.closeAtMs !== null && now >= duty.closeAtMs
    if (reached.length === 0 && !closing) {
      if (cursor !== duty.cursor) this.#put(dutyKey, { ...duty, cursor, deferred } satisfies VoteDuty)
      return nextDue(nextFree, pendingNew, duty.closeAtMs, deferred)
    }
    const from = closesFrom(duty, policy), said = await this.#say(log, voter, domain, policy, duty, reached, !pendingNew && now >= from, given)
    const marks = markWrites(duty.marks ?? [], reached.map(c => c[1] ?? now), longestMs, now)
    const lateMs = domain !== AUTHORITY_DOMAIN && reached.some(c => c[1] !== null && c[1] <= said.closed) ? said.closed : duty.lateMs
    // Closed once behind the last entry, and behind the latest date that a hidden one can have
    const closeAts = [...(duty.closeAtMs === null ? [] : [duty.closeAtMs]), ...reached.map(c => (c[1] ?? now) + policy.slackMs)].filter(at => at - policy.slackMs > said.closed)
    const lastHidden = said.hidden.reduce((at, [, until]) => Math.max(at, until + policy.slackMs), 0)
    const closeAtMs = closeAts.length > 0 ? closeAts.reduce((a, b) => Math.max(a, b), from) : lastHidden > 0 ? lastHidden : null
    this.#put(dutyKey, { ...said, cursor, deferred, closeAtMs, marks, ...(lateMs !== undefined ? { lateMs } : {}) } satisfies VoteDuty)
    return nextDue((await voter.journal.last(domain, 'entry'))!.n + policy.intervalMs, pendingNew, closeAtMs, deferred)
  }

  /**
   * List these on `domain`, and with `closes` close it up to `slackMs` ago: one vote, or as many as the list takes.
   * Each is in the journal before it is stored with the duty after it, so no two ever follow the same one. A vote says
   * nothing about what is dated later than itself, so an entry that hides its date is listed again until it can't be.
   */
  async #say(log: HostLogState, { key, journal }: Voter, domain: string, { slackMs }: ResolvedSettlement, duty: VoteDuty, reached: readonly Listed[], closes: boolean, given: ServiceVote[]): Promise<VoteDuty> {
    const { genesis: { logId }, authority: { signers: { step: under } } } = log, now = this.#now(), skew = this.#maxFutureSkewMs(log.genesis, domain)
    const hidden = new Map([...duty.hidden, ...reached.flatMap(([copy, at]) => at === null ? [[copy, now + skew] as const] : [])])
    // What it has closed it can't list any more
    const list = new Map<string, number | null>([...[...hidden.keys()].map(copy => [copy, null] as const), ...reached.filter(([, at]) => at !== null && at > duty.closed)])
    const all = [...list], record = votesRecord(genesisRecordOf(log.genesis, domain)!)
    let { closed } = duty, before: { readonly n: number; readonly id: string } | null = await journal.last(domain, 'entry')
    for (let from = 0; from === 0 || from < all.length; from += LISTED_AT_ONCE) {
      const at = Math.max(now, (before?.n ?? -1) + 1), last = from + LISTED_AT_ONCE >= all.length
      if (last && closes) closed = Math.max(closed, at - slackMs)
      const parts: EntryPart[] = [['after', before === null ? null : hexToBytes(before.id)], ...voteParts({
        under, list: all.slice(from, from + LISTED_AT_ONCE).map(([copy, t]) => ({ copy: hexToBytes(copy), at: t })), closed: last && closes && closed >= 0 ? closed : null,
      })]
      const head: EntryHead = { log: hexToBytes(logId), domain: record.domain, by: hexToBytes(key.id), at }, place = { domain, kind: 'entry', n: at } as const
      const { id, bytes: entry } = await journal.sign(place, async () => { const { id, entry } = await signVote(key, head, parts); return { id: bytesToHex(id), bytes: entry } })
      // Who hides nothing has one copy, named like the entry
      await this.#storeEntry(logId, { row: { domain: record.domain, label: domainLabel(record), id, copy: id, at, entry }, said: null, keys: [[KEY_SCHEME, key.publicKey]] }, skew)
      await journal.settled(place, id)
      given.push({ domain, id, atMs: at })
      before = { n: at, id }
    }
    return { ...duty, closed, hidden: [...hidden].filter(([, until]) => until > now) }
  }

  /**
   * Content-Intrinsic Negentropy reconciliation (§11.1):
   * Keyed STRICTLY by `(date, copy)` (or `(0, copy)` where the author is hidden) —
   * NEVER by sequencer-assigned positions!
   */
  reconcileUnsequenced(
    logId: string,
    domain: string,
    incoming: NegentropyMessage,
    options?: LogReader,
  ): Promise<{
    readonly nextMessage: NegentropyMessage | null
    readonly haveIds: readonly string[]
    readonly needIds: readonly string[]
  }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      await this.#checkDomainRead(log, domain, options?.reader)
      return this.#negentropy(logId, domain).reconcile(incoming)
    })
  }

  /**
   * The entries of `domain` that go by these names, each a copy's or an entry's own id, and the keys to check them with: at most
   * `PULL_PAGE_ENTRIES` names, and no more bytes than a page has, but always one. Those left out are missing here or have to be asked for again. For
   * whoever may pull the domain, a domain of votes included. Whoever asks checks each by its digest, so nobody's word counts.
   */
  entriesNamed(
    logId: string,
    domain: string,
    names: readonly string[],
    options?: LogReader,
  ): Promise<{ readonly entries: readonly StoredLogEntry[]; readonly keys: readonly WholeKey[] }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      await this.#checkDomainRead(log, domain, options?.reader)
      if (!Array.isArray(names) || names.length > PULL_PAGE_ENTRIES) throw new Error(`ENTRY_NAMES_INVALID: at most ${PULL_PAGE_ENTRIES} names`)
      const out = new Map<string, StoredLogEntry>()
      let size = 0
      all: for (let i = 0; i < names.length; i += 64) for (const copies of await Promise.all(names.slice(i, i + 64).map((name: string) => this.#stored(logId, domain, name)))) for (const { row } of copies) {
        if (out.has(row.copy)) continue
        size += encodeRecord(row).length
        if (out.size > 0 && size > LOG_BATCH_BYTES) break all
        out.set(row.copy, row)
      }
      const entries = [...out.values()]
      return { entries, keys: await this.#keysBesides(log, [{ after: undefined, rows: entries }]) }
    })
  }

  // --- Cross-Log Exported Lookup Views (§8.2) ---

  /** The root of the view a `publish_export` body describes (the whole view, or changes to its latest cut). */
  /** Where a log's exported views are kept. */
  #views(logId: string): ContentAddressedStore {
    return new ContentAddressedStore({ store: this.#callStore, prefix: LogStoreKeys.viewNodes(logId) })
  }

  async #exportedViewRoot(cas: ContentAddressedStore, logId: string, body: ExportedViewBody, keyMode: ProllyKeyMode): Promise<string> {
    const { domain, viewName, entries, changes } = body
    if ((entries === undefined) === (changes === undefined)) throw new Error('EXPORT_VIEW_BODY: publish entries or changes')
    if (entries !== undefined) {
      const prollyEntries = [...new Map(entries).entries()].map(([k, v]) => ({ key: utf8(k), value: v }))
      return buildProllyTree(cas, prollyEntries, { keyMode, domain: `export:${viewName}` })
    }
    const latest = await this.#get<number>(LogStoreKeys.latestView(logId, viewName))
    const base = latest === null ? null : await this.#get<PublishedExportView>(LogStoreKeys.view(logId, viewName, latest))
    if (!base || base.domain !== domain || base.keyMode !== keyMode) throw new Error(`EXPORT_VIEW_NO_BASE:${viewName} has no ${keyMode} cut in ${domain} to change`)
    return mutateProllyTree(cas, base.viewRoot, [
      ...changes!.removed.map(k => ({ type: 'delete' as const, key: utf8(k) })),
      ...changes!.set.map(([k, v]) => ({ type: 'set' as const, key: utf8(k), value: v })),
    ])
  }

  /**
   * The root a `publish_export` body would publish, for its publisher to sign (`signExportedViewCut`)
   * before `publishExportedView`. Checked like a publication; nothing is published.
   */
  draftExportedView(logId: string, request: SignedHostRequest<ExportedViewBody>): Promise<{ readonly viewRoot: string; readonly keyMode: ProllyKeyMode }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'publish_export', 'bind')
      if (!checked.ok) throw new Error(checked.reason)
      const { domain } = request.body
      if (domain === AUTHORITY_DOMAIN || !log.genesis.domains.some(d => d.domain === domain)) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      const keyMode: ProllyKeyMode = request.body.keyMode ?? 'hash-keyed'
      return { viewRoot: await this.#exportedViewRoot(this.#views(logId).createOverlay(), logId, request.body, keyMode), keyMode }
    })
  }

  /**
   * Publish an exported lookup view of a domain (signed `publish_export` request by a principal
   * holding `bind`), at the cut its publisher signed. The service only checks and stores it.
   */
  publishExportedView(
    logId: string,
    request: SignedHostRequest<ExportedViewBody & {
      /**
       * The cut: v1 (creator-signed), v2 quorum (M-of-N with optional rotationChain), or
       * v2 observation (`chronolog-release-observation/v1`).
       */
      readonly cut: ExportedViewCut
    }>,
  ): Promise<PublishedExportView> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'publish_export', 'bind')
      if (!checked.ok) throw new Error(checked.reason)
      const { domain, viewName } = request.body
      const dom = log.genesis.domains.find(d => d.domain === domain)
      if (!dom || domain === AUTHORITY_DOMAIN) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      const keyMode: ProllyKeyMode = request.body.keyMode ?? 'hash-keyed'
      const signed = request.body.cut

      const viewRoot = await this.#exportedViewRoot(this.#views(logId), logId, request.body, keyMode)
      if (signed === null || typeof signed !== 'object' || signed.logId !== logId || signed.domain !== domain || signed.viewName !== viewName || signed.viewRoot !== viewRoot) {
        throw new Error('EXPORT_CUT_INVALID: cut header does not match exported view')
      }
      let verifiedQuorumState: QuorumState | undefined
      let chained = signed
      if (signed.v === 2 && signed.auth.kind === 'quorum') {
        const latestPrevTime = await this.#get<number>(LogStoreKeys.latestView(logId, viewName))
        const prevView = latestPrevTime !== null ? await this.#get<PublishedExportView>(LogStoreKeys.view(logId, viewName, latestPrevTime)) : null
        const heldQuorum = prevView?.quorumState ?? deriveInitialQuorumFromGenesis(log.genesis, viewName)
        const verified = verifyExportedViewCutQuorum(signed, heldQuorum)
        if (!verified.ok) throw new Error(`EXPORT_CUT_INVALID: ${verified.reason}`)
        verifiedQuorumState = verified.state
        if (!viewName.startsWith('channel/')) {
          // Who signs next follows from the log, not from who signs now: whoever may remove a device leaves it out
          if (verified.state.authoritySeq > heldQuorum.authoritySeq) {
            const rules = authorityGenesisOf(log.genesis), { registers } = await this.#authorityAt(log), next = verified.state
            const all = viewSigners(rules, registers), out = all.filter(p => !next.signers.includes(p))
            if (next.authoritySeq !== heldQuorum.authoritySeq + 1 || next.threshold !== 1 || next.signers.some(p => !all.includes(p)) ||
                out.length > 1 || (out.length === 1 && !mayRemove(rules, registers, idOf(request.signer), out[0]!, this.#now()))) {
              throw new Error('EXPORT_SIGNERS_INVALID: not the set of signers the log gives')
            }
          }
          // The publisher sends its own step; the whole chain, for whoever follows from the start, is kept here
          const prior = prevView?.cut.auth.kind === 'quorum' ? prevView.cut.auth.rotationChain : []
          chained = { ...signed, auth: { ...signed.auth, rotationChain: [...prior, ...signed.auth.rotationChain.filter(c => c.authoritySeq > heldQuorum.authoritySeq)] } }
        }
      } else if (signed.v === 2 && signed.auth.kind === 'observation') {
        if (!isWellFormedObservationCut(signed)) throw new Error('EXPORT_CUT_INVALID: malformed observation cut')
        const obs = await (await import('./release-observation.js')).verifyReleaseObservation(this.#cas, signed.auth.certificateRef, {
          expectedCut: signed,
          expectedSourceLogId: logId,
          expectedViewName: viewName,
        })
        if (!obs.valid) throw new Error(`EXPORT_CUT_INVALID: ${obs.reason ?? 'invalid release observation'}`)
      } else {
        throw new Error('EXPORT_CUT_INVALID: unsupported cut version')
      }
      const cutTimeMs = signed.cutTimeMs
      if (cutTimeMs > this.#now() + REQUEST_FRESHNESS_MS) throw new Error('EXPORT_CUT_INVALID: dated ahead of the service clock')
      const key = LogStoreKeys.view(logId, viewName, cutTimeMs)
      const existing = await this.#get<PublishedExportView>(key)
      if (existing) {
        if (existing.viewRoot === viewRoot && existing.domain === domain) return existing
        throw Object.assign(new Error('EXPORT_CUT_CONFLICT: retry after this millisecond'), { retryable: true })
      }
      const latestTime = await this.#get<number>(LogStoreKeys.latestView(logId, viewName))
      if (latestTime !== null && cutTimeMs < latestTime) throw new Error('EXPORT_CUT_STALE: a later cut of this view is published')
      const published: PublishedExportView = {
        logId,
        domain,
        viewName,
        cutTimeMs,
        viewRoot,
        keyMode,
        cut: chained,
        ...(verifiedQuorumState !== undefined ? { quorumState: verifiedQuorumState } : {}),
      }
      this.#put(key, published)
      this.#put(LogStoreKeys.latestView(logId, viewName), cutTimeMs)
      return published
    })
  }

  proveExportedViewLookup(
    logId: string,
    viewName: string,
    key: Uint8Array,
    cutTimeMs?: number,
  ): Promise<ExportedViewLookupBundle> {
    return this.#run(async () => {
      await this.#getLog(logId)
      const view = await this.#exportedView(logId, viewName, cutTimeMs)
      const proof = await proveProllyLookup(this.#views(logId), view.viewRoot, key)
      return { ...view, proof }
    })
  }

  /**
   * Prove completeness of every entry matching `query` (`prefix` or `[startKey, endKey)`) in an
   * `order-keyed` exported view at `cutTimeMs` (or the latest cut).
   */
  proveExportedViewRange(
    logId: string,
    viewName: string,
    query: Omit<ProveProllyRangeQuery, 'partition'>,
    cutTimeMs?: number,
  ): Promise<ExportedViewRangeBundle> {
    return this.#run(async () => {
      await this.#getLog(logId)
      const view = await this.#exportedView(logId, viewName, cutTimeMs)
      if (view.keyMode !== 'order-keyed') throw new Error(`EXPORT_VIEW_NOT_ENUMERABLE:${viewName} is hash-keyed`)
      const proof = await proveProllyRange(this.#views(logId), view.viewRoot, { ...query, partition: 'public' })
      return { ...view, proof }
    })
  }

  /**
   * A page of an `order-keyed` exported view at a cut (the latest by default, or `cutTimeMs`), with
   * the statement settling it: its entries in key order after `after`, or with `since` only those
   * that changed since the cut at that height (O(changed) to find). What a target needs to import a
   * delegation view, and to follow it. With `limit` 0 the cut alone, of any view. Public, as lookups of the view are.
   */
  readExportedView(
    logId: string,
    viewName: string,
    options: { readonly cutTimeMs?: number; readonly since?: number; readonly after?: Uint8Array; readonly limit?: number } = {},
  ): Promise<ExportedViewPage> {
    return this.#run(async () => {
      const { genesis } = await this.#getLog(logId)
      const view = { ...await this.#exportedView(logId, viewName, options.cutTimeMs), genesis }
      if (options.limit === 0) return { ...view, entries: [], next: null }
      if (view.keyMode !== 'order-keyed') throw new Error(`EXPORT_VIEW_NOT_ENUMERABLE:${viewName} is hash-keyed`)
      const cas = this.#views(logId)
      const limit = Math.max(1, Math.min(options.limit ?? MAX_EXPORTED_VIEW_READ, MAX_EXPORTED_VIEW_READ))
      const after = options.after
      let found: { readonly key: Uint8Array; readonly value: Uint8Array | null }[]
      if (options.since === undefined) {
        const range = await rangeProllyEntries(cas, view.viewRoot, { ...(after !== undefined ? { start: after, startInclusive: false } : {}), limit })
        found = range.map(e => ({ key: e.key, value: e.value }))
      } else {
        const from = await this.#exportedView(logId, viewName, options.since)
        const diff = await diffProllyTreeHashes(cas, from.viewRoot, view.viewRoot)
        const keys = [...diff.added, ...diff.changed.map(c => ({ key: c.key, valueHash: c.newValueHash })), ...diff.removed.map(r => ({ key: r.key, valueHash: null }))]
          .filter(e => after === undefined || compareBytes(e.key, after) > 0)
          .sort((a, b) => compareBytes(a.key, b.key))
          .slice(0, limit)
        found = []
        for (const e of keys) found.push({ key: e.key, value: e.valueHash === null ? null : (await cas.get(e.valueHash))!.bytes })
      }
      // Within a page of bytes (at least one entry); the next page goes on after the last
      const entries: { readonly key: Uint8Array; readonly value: Uint8Array | null }[] = []
      let bytes = 0
      for (const e of found) {
        const size = e.key.byteLength + (e.value?.byteLength ?? 0)
        if (entries.length > 0 && bytes + size > EXPORTED_VIEW_PAGE_BYTES) break
        entries.push(e)
        bytes += size
      }
      const more = entries.length < found.length || found.length === limit
      return { ...view, entries, next: more && entries.length > 0 ? entries[entries.length - 1]!.key : null }
    })
  }

  async #exportedView(logId: string, viewName: string, cutTimeMs: number | undefined): Promise<PublishedExportView> {
    const time = cutTimeMs ?? (await this.#get<number>(LogStoreKeys.latestView(logId, viewName)))
    if (time === null) throw new Error(`EXPORT_VIEW_NOT_FOUND:${viewName}`)
    const view = await this.#get<PublishedExportView>(LogStoreKeys.view(logId, viewName, time))
    if (!view) throw new Error(`EXPORT_VIEW_TIME_NOT_FOUND:${viewName}@${time}`)
    return view
  }

  /** A log's genesis, as part of its rights: anyone checks it against the log id with `isGenesisOf`. */
  genesisOf(logId: string, options?: LogReader): Promise<DomainLogGenesis> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      await this.#checkDomainRead(log, AUTHORITY_DOMAIN, options?.reader)
      return log.genesis
    })
  }

  async #checkRestoreRequest(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }> | undefined, step: RestoreStep): Promise<PrincipalId> {
    if (request === undefined) throw new Error('RESTORE_UNAUTHORIZED: a signed restore_log request is required')
    const problem = request.body?.step !== step ? 'REQUEST_MISMATCH' : this.#requestProblem(request, 'restore_log', logId)
    if (problem !== null) throw new Error(`RESTORE_UNAUTHORIZED: ${problem}`)
    const signerHex = idOf(request.signer)
    const nonceKey = `restore:${logId}:${signerHex}:${request.nonce}`
    const refused = await this.#checkFresh(request.issuedAtMs, nonceKey)
    if (refused !== null) throw new Error(`RESTORE_UNAUTHORIZED: ${refused}`)
    this.#useNonce(nonceKey, request.issuedAtMs)
    return signerHex
  }

  async #restoreProgress(genesis: DomainLogGenesis): Promise<RestoreProgress> {
    const counts: Record<string,number> = {}
    for (const {domain} of logRecordsOf(genesis)) counts[domain] = (await this.#scan(EntryKeys.entries(genesis.logId,domain))).length
    return counts
  }

  beginRestore(params: {
    readonly genesis: DomainLogGenesis
    readonly request: SignedHostRequest<{ readonly step: RestoreStep }>
  }): Promise<RestoreProgress> {
    return this.#run(async () => {
      const genesis = asRead(params.genesis), logId = genesis.logId
      assertGenesisRecords(genesis, AUTHORITY_DOMAIN)
      assertForkBaseBeforeGenesis(genesis)
      await this.#checkRestoreRequest(logId, params.request, 'begin')
      const existing = await this.#restoring(logId)
      if (existing !== null) {
        return this.#restoreProgress(existing.genesis)
      }
      const meta = await this.#meta(logId)
      // What this device has beyond a restored log is added to it. Nobody hears yet how much is there
      if (meta?.restored === true && !meta.deleted) return {}
      const cached = this.#logs.get(logId)
      if ((meta !== null && !meta.deleted) || (cached !== undefined && !cached.deleted)) {
        throw new Error('LOG_EXISTS: this service holds the log')
      }
      for await (const e of this.store.iteratePrefix(LogStoreKeys.log(logId))) {
        if (e.key !== LogStoreKeys.meta(logId)) throw new Error('RESTORE_STORE_NOT_EMPTY: records of the log remain here')
      }
      this.#put(LogStoreKeys.restoring(logId), { protocol: CHRONOLOG_PROTOCOL, genesis: genesisBytes(genesis) } satisfies StoredGenesis)
      return this.#restoreProgress(genesis)
    })
  }

  /**
   * Verify every presented entry (`checkedEntry`) and vote before staging it at a fresh storage position;
   * repeating a page is idempotent. One sealed for an epoch that is over by now was given in time: it goes back as it is.
   */
  restoreRecords(logId: string, page: RestorePage, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<RestoreProgress> {
    return this.#run(async () => {
      const by = await this.#checkRestoreRequest(logId,request,'records')
      const staged = await this.#restoring(logId)
      if (!staged) {
        const log = await this.#restored(logId)
        if (log === null) throw new Error('RESTORE_NOT_BEGUN')
        return this.#addRecords(log, page, by)
      }
      const { entries, votes } = await this.#checkedPage(staged.genesis, page)
      await this.#storeRestored(staged.genesis, votes)
      await this.#storeRestored(staged.genesis, entries)
      return this.#restoreProgress(staged.genesis)
    })
  }

  /** The page's entries, and the votes on them as entries of their own domain, with the keys of who signed them: every one verified. */
  async #checkedPage(genesis: DomainLogGenesis, page: RestorePage): Promise<{ readonly entries: readonly NewEntry[]; readonly votes: readonly NewEntry[] }> {
    const spec = logRecordsOf(genesis).find(d=>d.domain===page.domain)
    const entries = page.entries ?? [], votes = page.votes ?? []
    if (!spec || !Array.isArray(entries) || !Array.isArray(votes) || entries.length + votes.length > RESTORE_PAGE_ENTRIES) throw new Error('RESTORE_PAGE_INVALID')
    const records = votesRecord(spec), keyOf = keysBeside(page.keys)
    const whole = ({ row, entry: said }: CheckedEntry): NewEntry => ({ row, said, keys: signerKeys([row.entry!], keyOf) })
    return {
      votes: (votes as readonly Uint8Array[]).map(entry => {
        const checked = checkedEntry(genesis, records, entry, keyOf)
        if (checked === null) throw new Error('RESTORE_ENTRY_INVALID')
        return whole(checked)
      }),
      entries: (entries as readonly StoredLogEntry[]).map(entry => {
        // Of one whose content the log took back there is the place alone
        const checked = entry?.entry instanceof Uint8Array ? checkedEntry(genesis, spec, entry.entry, keyOf) : null
        if (entry?.domain !== page.domain || (entry.entry === undefined ? !isStub(spec, entry) : checked === null)) throw new Error('RESTORE_ENTRY_INVALID')
        if (checked !== null) return whole(checked)
        const { domain, label, id, copy, at } = entry
        return { row: { domain, label, id, copy, at, ...(entry.pruned === true ? { pruned: true as const } : {}) }, said: null, keys: [] }
      }),
    }
  }

  /** Store the checked ones that aren't here yet, each at a fresh position; answers with those. */
  async #storeRestored(genesis: DomainLogGenesis, entries: readonly NewEntry[]): Promise<StoredLogEntry[]> {
    const { logId } = genesis, fresh: StoredLogEntry[] = []
    for (const entry of entries) {
      const { domain, copy } = entry.row
      if (await this.#storedCopy(logId, domain, copy) === null) fresh.push(await this.#storeEntry(logId, entry, this.#maxFutureSkewMs(genesis, votedOn(domain) ?? domain)))
    }
    return fresh
  }

  /** The log, if it is one that a device gave back and that still takes what others have beyond it. */
  async #restored(logId: string): Promise<HostLogState | null> {
    const log = this.#logs.get(logId) ?? await this.#load(logId)
    return log !== null && !log.deleted && log.restored ? log : null
  }

  #governs({ genesis, authority }: Pick<HostLogState, 'genesis' | 'authority'>, by: PrincipalId): boolean {
    return !this.#isSuspended({ genesis, authority }, by) && capable(authorityGenesisOf(genesis), authority, by, 'govern', PAGE, this.#now())
  }

  /** Whether `by` may open or drop a staged log, by the authority in it (`mayRestore`). */
  #mayRestore({ genesis, authority }: Pick<HostLogState, 'genesis' | 'authority'>, by: PrincipalId): boolean {
    return !this.#isSuspended({ genesis, authority }, by) && mayRestore(authorityGenesisOf(genesis), authority, by, this.#now())
  }

  /**
   * Add a page to a restored log, from a device that governs it. The log may have been given back by an older copy that
   * doesn't know this device yet. Then its authority entries wait apart, for this device alone, until together with the
   * log's own they show that it governs: they join the log then, and the other domains follow.
   */
  async #addRecords(log: HostLogState, page: RestorePage, by: PrincipalId): Promise<RestoreProgress> {
    const { genesis } = log, { logId } = genesis, waiting = LogStoreKeys.adding(logId, by)
    const { entries, votes } = await this.#checkedPage(genesis, page)
    if (!this.#governs(log, by)) {
      if (page.domain !== AUTHORITY_DOMAIN) throw new Error('RESTORE_UNAUTHORIZED: only a device that governs the log adds to it')
      for (const { row, keys } of entries) if (await this.#storedCopy(logId, AUTHORITY_DOMAIN, row.copy) === null) this.#put(waiting + row.copy, { row, keys } satisfies WaitingEntry)
      const rows = await this.#scan(waiting)
      const added = rows.map(({ value }) => { const { row, keys } = decodeRecord<WaitingEntry>(value); return { row, keys, said: readEntry(decodeEntry(row.entry!)) } })
      const { registers } = await this.#authorityAt(log, undefined, added)
      if (!this.#governs({ genesis, authority: registers }, by)) return {}
      for (const row of rows) this.#del(row.key)
      await this.#addAuthority(log, added)
    } else if (page.domain === AUTHORITY_DOMAIN) {
      await this.#addAuthority(log, entries)
    } else {
      const { withdrawn, hidden } = log.authority
      const bare = entries.map((entry): NewEntry => {
        const { entry: body, ...stub } = entry.row, at = domainFactKey(page.domain, stub.id)
        if (withdrawn.has(at)) return { row: stub, said: null, keys: [] }
        if (body === undefined && stub.pruned !== true && !hidden.has(at)) throw new Error('RESTORE_ENTRY_INVALID')
        return entry
      })
      for (const entry of await this.#storeRestored(genesis, bare)) await this.#countGuest(log, entry)
    }
    const added = await this.#storeRestored(genesis, votes), key = this.#voterKey(log)
    if (added.some(({ entry }) => bytesToHex(outerEntry(entry!).entry.head.by) === key.id)) await this.#forgot(log, await this.#voterOf(log))
    return this.#restoreProgress(genesis)
  }

  /** Authority entries that a restored log lacked, whatever their dates: all of it is folded again, and what they withdraw or hide goes. */
  async #addAuthority(log: HostLogState, entries: readonly NewEntry[]): Promise<void> {
    if ((await this.#storeRestored(log.genesis, entries)).length === 0) return
    const before = log.authority, { registers } = await this.#authorityAt(log)
    log.authority = registers
    log.authorityEval = evaluateAuthority(authorityGenesisOf(log.genesis), registers)
    log.authorityEvalFor = registers
    log.fold = null
    this.#saveAuthority(log)
    await this.#forgetWithdrawn(log, before)
  }

  /** What the authority withdrew or hid since `before` goes from every domain. */
  async #forgetWithdrawn(log: HostLogState, before: AuthorityRegisters): Promise<void> {
    if (log.authority.withdrawn.size <= before.withdrawn.size && log.authority.hidden.size <= before.hidden.size) return
    for (const { domain } of log.genesis.domains) {
      await this.#forgetEntries(log, domain, [...factsNamedIn(log.authority.withdrawn, domain)].filter(id => !before.withdrawn.has(domainFactKey(domain, id))), { withdrawn: true })
      await this.#forgetHidden(log, domain, before)
    }
  }

  /** Index a guest's entry that came with a restore: the limits count it (log-guest-quota.ts), and it may carry a sign-in (signals). */
  async #countGuest(log: HostLogState, row: StoredLogEntry): Promise<void> {
    const { genesis } = log, { logId } = genesis, { domain, copy: id } = row, spec = genesisRecordOf(genesis, domain)
    if (row.entry === undefined || spec === undefined || domainLabel(spec) !== 'public') return
    const entry = readEntry(decodeEntry(row.entry)), item = await this.#guestQuotaItemAt(log, row, entry)
    if (item === null) return
    this.#put(EntryKeys.guests(logId) + logTimeKey(item.t) + '-' + id, { id, domain, t: item.t, key: item.key, account: item.account, bytes: item.bytes } satisfies HeldGuestFact)
    const signedIn = item.account != null ? signedInGuestOf(entry) : null
    if (signedIn === null) return
    const key = EntryKeys.signedInGuest(logId, entry.by)
    this.#put(key, laterSignedInGuest(await this.#get<SignedInGuest>(key), signedIn))
  }

  /**
   * Open the staged log, as one that takes what other devices have beyond it (`StoredLogMeta.restored`). This service votes on in
   * it only if all it signed there is back (`#voterOf`). For a device that added to such a log it is the end of that: nothing is staged.
   */
  completeRestore(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<DomainLogGenesis> {
    return this.#run(async () => {
      const staged = await this.#restoring(logId)
      const added = staged === null ? await this.#restored(logId) : null
      if (staged === null && added === null) throw new Error('RESTORE_NOT_BEGUN: call beginRestore first')
      const signerHex = await this.#checkRestoreRequest(logId, request, 'complete')
      if (added !== null) {
        for (const row of await this.#scan(LogStoreKeys.adding(logId, signerHex))) this.#del(row.key)
        if (!this.#governs(added, signerHex)) throw new Error('RESTORE_UNAUTHORIZED: only a device that governs the log adds to it')
        return added.genesis
      }
      const { genesis } = staged!
      const state = await this.#authorityAt({genesis})
      if (!this.#mayRestore({ genesis, authority: state.registers }, signerHex)) {
        throw new Error('RESTORE_UNAUTHORIZED: only who governs the restored log opens it, or who made it while nobody who governs it was there')
      }
      for (const {domain} of genesis.domains) {
        for (const row of await this.#scan(EntryKeys.entries(logId,domain))) {
          const entry = decodeRecord<StoredLogEntry>(row.value)
          const at = domainFactKey(domain, entry.id)
          if (state.registers.withdrawn.has(at)) {
            this.#stripBody(row.key, entry)
            await this.#nameContent(logId, contentNamer.entry(entry.copy), [])
          } else if (entry.entry === undefined && entry.pruned !== true && !state.registers.hidden.has(at)) throw new Error('RESTORE_ENTRY_INVALID')
        }
      }
      await this.#nameContent(logId, contentNamer.genesis, contentResourceHashes([genesis]))
      this.#put(LogStoreKeys.meta(logId),{ protocol: CHRONOLOG_PROTOCOL, genesis: genesisBytes(genesis), store: newStoreName(), deleted: false, restored: true } satisfies StoredLogMeta)
      this.#putAuthority(logId, null, state.registers)
      this.#logs.delete(logId)
      this.#del(LogStoreKeys.restoring(logId))
      this.#appended.add(logId)
      const restored = this.#announce(logId)
      restored.entries = null
      restored.sealed = null
      const log = await this.#getLog(logId)
      for (const spec of genesis.domains) {
        if (domainLabel(spec) === 'public') for (const row of await this.#scan(EntryKeys.entries(logId, spec.domain))) await this.#countGuest(log, decodeRecord<StoredLogEntry>(row.value))
      }
      return genesis
    })
  }

  /**
   * Drop a staged restore, a batch of records per call: call again until it answers `done`. Asked
   * by this service or by an admin as the staged authority says.
   */
  abortRestore(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<{ readonly done: boolean }> {
    return this.#run(async () => {
      const staged = await this.#restoring(logId)
      if (staged === null) throw new Error('RESTORE_NOT_BEGUN: no restore of this log is staged')
      const signerHex = await this.#checkRestoreRequest(logId, request, 'abort')
      if (signerHex !== this.identity.id) {
        const state = await this.#authorityAt(staged)
        if (!this.#mayRestore({ genesis: staged.genesis, authority: state.registers }, signerHex)) {
          throw new Error('RESTORE_UNAUTHORIZED')
        }
      }
      let removed = 0
      for await (const e of this.store.iteratePrefix(LogStoreKeys.log(logId))) {
        if (e.key === LogStoreKeys.restoring(logId) || e.key === LogStoreKeys.meta(logId)) continue
        this.#del(e.key)
        if (++removed >= 5_000) return { done: false }
      }
      await this.#deleteContent(logId)
      this.#del(LogStoreKeys.restoring(logId))
      return { done: true }
    })
  }

  // --- The content a log holds, and who names it ---

  /** One more names each of `hashes`: a root is kept for its upload no longer, it goes with the last that names it. */
  async #useContent(logId: string, hashes: readonly string[]): Promise<void> {
    const keys = hashes.map(hash => LogStoreKeys.content(logId, hash))
    for (const [i, mark] of (await this.#getMany<ContentMark>(keys)).entries()) {
      const [state, uses] = mark ?? NO_CONTENT
      this.#put(keys[i]!, [state, uses + 1, 0] satisfies ContentMark)
    }
  }

  /** Mark nodes (with their links) whose whole graph the log holds: from here on each counts as naming what it links. */
  async #markWhole(logId: string, nodes: ReadonlyMap<string, readonly string[]>): Promise<void> {
    const hashes = [...nodes.keys()]
    const marks = await this.#getMany<ContentMark>(hashes.map(hash => LogStoreKeys.content(logId, hash)))
    const links = new Map<string, number>()
    for (const [i, hash] of hashes.entries()) {
      const [state, uses, kept] = marks[i] ?? NO_CONTENT
      if (state >= ContentState.WHOLE) continue
      this.#put(LogStoreKeys.content(logId, hash), [ContentState.WHOLE, uses, kept] satisfies ContentMark)
      for (const link of nodes.get(hash)!) links.set(link, (links.get(link) ?? 0) + 1)
    }
    const linked = [...links]
    for (const [i, mark] of (await this.#getMany<ContentMark>(linked.map(([hash]) => LogStoreKeys.content(logId, hash)))).entries()) {
      const [state, uses, kept] = mark ?? NO_CONTENT
      this.#put(LogStoreKeys.content(logId, linked[i]![0]), [state, uses + linked[i]![1], kept] satisfies ContentMark)
    }
  }

  /** Roots put before anything names them stay until something has: then they go with the last that does. */
  async #keepRoots(logId: string, roots: readonly string[]): Promise<void> {
    const keys = [...new Set(roots)].map(root => LogStoreKeys.content(logId, root))
    for (const [i, mark] of (await this.#getMany<ContentMark>(keys)).entries()) {
      if (mark !== null && mark[1] === 0 && mark[2] === 0) this.#put(keys[i]!, [mark[0], 0, 1] satisfies ContentMark)
    }
  }

  /** `namer` names these roots and no others: what nothing names any more is the log's no longer. */
  async #nameContent(logId: string, namer: string, roots: readonly string[]): Promise<void> {
    const key = LogStoreKeys.contentNames(logId, namer)
    const before = new Set(await this.#get<readonly string[]>(key) ?? []), now = new Set(roots)
    if (now.size > 0) this.#put(key, [...now])
    else if (before.size > 0) this.#del(key)
    await this.#useContent(logId, [...now].filter(root => !before.has(root)))
    await this.#dropContent(logId, [...before].filter(root => !now.has(root)))
  }

  /**
   * Take one naming of each of `hashes` away. A node without any is the log's no longer, nor is what
   * only it linked; its bytes go if no other log of the store holds it. Costs what goes, however much
   * the log holds. `loose`: nothing named them, and those that something names by now stay.
   */
  async #dropContent(logId: string, hashes: readonly string[], loose = false): Promise<number> {
    let deleted = 0
    const dropped: string[] = []
    for (let level = hashes; level.length > 0;) {
      const taken = new Map<string, number>()
      for (const hash of level) taken.set(hash, (taken.get(hash) ?? 0) + 1)
      const names = [...taken]
      const marks = await this.#getMany<ContentMark>(names.map(([hash]) => LogStoreKeys.content(logId, hash)))
      const gone: { readonly hash: string; readonly state: number }[] = []
      for (const [i, [hash, times]] of names.entries()) {
        const mark = marks[i]
        if (mark == null) continue
        const uses = mark[1] - (loose ? 0 : times)
        if (uses > 0 || mark[2] === 1) {
          if (!loose) this.#put(LogStoreKeys.content(logId, hash), [mark[0], uses, mark[2]] satisfies ContentMark)
        } else gone.push({ hash, state: mark[0] })
      }
      loose = false
      const next: string[] = []
      for (let at = 0; at < gone.length; at += CONTENT_DROP_PARALLEL) {
        const batch = gone.slice(at, at + CONTENT_DROP_PARALLEL)
        const read = await Promise.all(batch.map(({ hash, state }) => Promise.all([
          state === ContentState.WHOLE ? this.#cas.getRaw(hash, 'public') : null,
          state === ContentState.NONE ? true : this.#heldElsewhere(logId, hash),
        ])))
        for (const [i, { hash }] of batch.entries()) {
          const [encoded, elsewhere] = read[i]!
          if (encoded !== null) next.push(...decodeCasNode(encoded).links)
          this.#del(LogStoreKeys.content(logId, hash))
          dropped.push(hash)
          if (!elsewhere) { this.#del(`cas/pub/${hash}`); deleted++ }
        }
      }
      level = next
    }
    if (deleted > 0) this.#contentGone()
    await this.#foundContent(logId, dropped)
    return deleted
  }

  /**
   * A read found these nodes missing, though the log holds them. Until they are back no `WHOLE` counts as held
   * (`heldWhole`), so a device that has them finds its way down to them and sends them again. The marks stay: they
   * say who names what.
   */
  async #loseContent(logId: string, hashes: readonly string[]): Promise<void> {
    const marks = await this.#getMany<ContentMark>(hashes.map(hash => LogStoreKeys.content(logId, hash)))
    const before = await this.#lost(logId), lost = new Set(before)
    for (const [i, hash] of hashes.entries()) {
      if ((marks[i]?.[0] ?? ContentState.NONE) !== ContentState.NONE && lost.size < MAX_LOST_CONTENT && (await this.#cas.getRaw(hash, 'public')) === null) lost.add(hash)
    }
    if (lost.size > before.size) this.#put(LogStoreKeys.lostContent(logId), [...lost])
  }

  async #lost(logId: string): Promise<Set<string>> {
    return new Set(await this.#get<readonly string[]>(LogStoreKeys.lostContent(logId)) ?? [])
  }

  /** These nodes are stored again, or the log's no longer. */
  async #foundContent(logId: string, hashes: readonly string[]): Promise<void> {
    const lost = hashes.length === 0 ? null : await this.#lost(logId)
    if (lost === null || !hashes.some(hash => lost.has(hash))) return
    for (const hash of hashes) lost.delete(hash)
    const left = [...lost]
    if (left.length > 0) this.#put(LogStoreKeys.lostContent(logId), left)
    else this.#del(LogStoreKeys.lostContent(logId))
  }

  async #heldElsewhere(logId: string, hash: string): Promise<boolean> {
    const own = LogStoreKeys.content(logId, hash)
    return (await this.#scan(LogStoreKeys.contentHolders(hash))).some(e => e.key !== own && decodeRecord<ContentMark>(e.value)[0] !== ContentState.NONE)
  }

  #contentGone(): void {
    this.#contentChanged = true
    this.#invalidateTransfers()
  }

  /** Delete all content of a log, but for the nodes another log of the store holds: `shared` counts those. */
  async #deleteContent(logId: string): Promise<{ readonly deleted: number; readonly shared: number }> {
    let deleted = 0, shared = 0
    const mine: string[] = [], others = new Set<string>()
    for (const { key, value } of await this.#scan('content/')) {
      const [, hash, holder] = key.split('/') as [string, string, string]
      const held = decodeRecord<ContentMark>(value)[0] !== ContentState.NONE
      if (holder === logId) this.#del(key)
      if (held) { if (holder === logId) mine.push(hash); else others.add(hash) }
    }
    for (const hash of mine) {
      if (others.has(hash)) shared++
      else { this.#del(`cas/pub/${hash}`); deleted++ }
    }
    if (deleted > 0) this.#contentGone()
    return { deleted, shared }
  }

  /**
   * Delete nodes put more than a day ago that no root took in: uploads broken off. A host runs it now
   * and then. What an entry named goes when the last entry naming it is withdrawn, without a sweep.
   */
  sweepContent(): Promise<{ readonly deleted: number }> {
    return this.#run(async () => {
      let deleted = 0
      for (const { key, value } of await this.#scan('loose/')) {
        const [, at, logId] = key.split('/') as [string, string, string]
        if (Number(at) > this.#now() - LOOSE_CONTENT_MS) break
        deleted += await this.#dropContent(logId, decodeRecord<readonly string[]>(value), true)
        this.#del(key)
      }
      return { deleted }
    })
  }

  /**
   * Delete a log (signed `delete_log` request by an admin), its content with it, in one step. Nodes
   * another log of the store holds stay with that log (`sharedNodes`). Its id stays taken.
   */
  deleteLog(request: SignedHostRequest<Record<string, never>>): Promise<{
    readonly deletedLogId: string
    readonly deletedNodes: number
    readonly sharedNodes: number
  }> {
    return this.#run(async () => {
      const logId = request.logId
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'delete_log', 'govern')
      if (!checked.ok) throw new Error(checked.reason)
      for (const key of await this.#keys(LogStoreKeys.log(logId))) this.#del(key)
      this.#del(EntryKeys.nextVote(logId))
      log.deleted = true
      this.#saveMeta(log)
      const { deleted, shared } = await this.#deleteContent(logId)
      return { deletedLogId: logId, deletedNodes: deleted, sharedNodes: shared }
    })
  }

  /**
   * Store public content for a log (program modules, packages, public assets): CAS nodes whose
   * hashes are checked, retained for the log, and served by `getContent`. Needs `write`. Private
   * content never comes here in plaintext; it travels sealed.
   */
  putContent(request: PutContentRequest): Promise<{ readonly stored: number }> {
    return this.#run(async () => {
      const { stored } = await this.#ingestContent(request)
      return { stored }
    })
  }

  /** Validate, authorize, meter, store and retain a `put_content` request inside the active service transaction. */
  async #ingestContent(request: PutContentRequest): Promise<{ readonly stored: number; readonly plainNodes: ReadonlyMap<string, Uint8Array> }> {
    const log = await this.#getLog(request.logId)
    const checked = await this.#checkRequest(log, request, 'put_content', null)
    if (!checked.ok) throw new Error(`CONTENT_UNAUTHORIZED:${checked.reason}`)
    const body: unknown = request.body
    const rawCredential: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['credential'] : undefined
    let guest: { readonly account: string | null } | undefined
    let guestNowMs = 0
    if (!isJoined(log.authority, checked.signerHex) || !this.#writesIn(log, log.authority, checked.signerHex, this.#now())) {
      guestNowMs = this.#now()
      guest = guestContentStanding(authorityGenesisOf(log.genesis), log.authority, checked.signerHex, rawCredential, guestNowMs)
      if (guest === undefined) throw new Error('CONTENT_UNAUTHORIZED:REQUEST_UNAUTHORIZED:write')
    }
    const rawNodes: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['nodes'] : undefined
    const rawRoots: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['roots'] : undefined
    if (!Array.isArray(rawNodes) || !Array.isArray(rawRoots) || rawRoots.length > 4096) throw new Error('CONTENT_INVALID')
    const nodes: TransferredCasNode[] = []
    const plainNodes = new Map<string, Uint8Array>()
    let bytes = 0
    // A compressed node body (`encodeCasBody`) is inflated and hash-checked like a plain one.
    // The batch limit counts the bytes sent; what they inflate to has its own, larger bound.
    const inflate = { inflated: 0, max: LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES }
    for (const raw of rawNodes as unknown[]) {
      const n = raw as Partial<TransferredCasNode> | null
      if (n === null || typeof n !== 'object' || typeof n.hash !== 'string' || !/^[0-9a-f]{64}$/u.test(n.hash) || !(n.encoded instanceof Uint8Array)) {
        throw new Error('CONTENT_INVALID')
      }
      if (n.partition !== 'public') throw new Error('CONTENT_NOT_PUBLIC: private content travels sealed')
      let encoded: Uint8Array
      try { encoded = plainCasTransferBody(n.hash, n.encoded, this.#cas.maxChunkBytes + 65_536, inflate) } catch { throw new Error('CONTENT_BATCH_TOO_LARGE') }
      bytes += n.encoded.byteLength
      nodes.push({ hash: n.hash, encoded, partition: 'public' })
      plainNodes.set(n.hash, encoded)
    }
    const roots = rawRoots as unknown[]
    // Match publishContent and getContent: a valid node cannot be split across batches.
    const limit = nodes.length === 1 ? this.#cas.maxChunkBytes + 65_536 : LOG_SERVICE_CONTENT_BATCH_BYTES
    if (bytes > limit) throw new Error('CONTENT_BATCH_TOO_LARGE')
    const known = new Set(nodes.map(n => n.hash))
    const rootHashes: string[] = []
    const toVerify: string[] = []
    for (const r of roots) {
      if (typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r)) throw new Error('CONTENT_INVALID')
      rootHashes.push(r)
      if (!known.has(r)) toVerify.push(r)
    }
    if (toVerify.length > 0) {
      const sharedHits = await this.#sharedManyWhole(toVerify)
      const checkLocal: string[] = []
      for (let i = 0; i < toVerify.length; i++) {
        if (!sharedHits[i]) checkLocal.push(toVerify[i]!)
      }
      if (checkLocal.length > 0) {
        const marks = await this.#getMany<ContentMark>(checkLocal.map(r => LogStoreKeys.content(request.logId, r)))
        if (marks.some(m => (m?.[0] ?? 0) === ContentState.NONE)) throw new Error('CONTENT_ROOT_UNKNOWN')
      }
    }
    // A guest's upload counts against the log's guest limits like a guest's fact: without it,
    // anyone a log lets write as a guest could store and retain content without bound
    if (guest !== undefined && (nodes.length > 0 || rootHashes.length > 0)) {
      const refused = await this.#countGuestUpload(log, checked.signerHex, guest, guestNowMs)
      if (refused !== null && !refused.ok) throw new Error(`CONTENT_RATE_LIMITED:${refused.code}`)
    }
    if (nodes.length > 0) await this.#cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: 'public' as const })))
    await this.#foundContent(request.logId, nodes.map(n => n.hash))
    // A leaf is whole at once; an internal node once its graph is checked, under a root.
    const uploadedLinks = nodes.length > 0 ? new Map<string, readonly string[]>() : undefined
    const marks = await this.#getMany<ContentMark>(nodes.map(n => LogStoreKeys.content(request.logId, n.hash)))
    for (const [i, n] of nodes.entries()) {
      const links = decodeCasNode(n.encoded).links
      uploadedLinks!.set(n.hash, links)
      const [state, uses, kept] = marks[i] ?? NO_CONTENT
      if (state === ContentState.NONE) this.#put(LogStoreKeys.content(request.logId, n.hash), [links.length === 0 ? ContentState.LEAF : ContentState.NODE, uses, kept] satisfies ContentMark)
    }
    // Each root must have its full graph here, sent now or held before: it is then marked whole,
    // so `holdsContent` and future CoW deltas recognize it in O(1). A root missing a
    // node is refused (`CONTENT_UNAVAILABLE:<hash>`) and nothing of the request is recorded: kept,
    // it would be retained and named held while a reader finds the node missing, and a writer that
    // skipped the node on a hint (`LogSession.#hostHolds`) would never learn to send it.
    if (rootHashes.length > 0) {
      const checkRoots = rootHashes.filter(r => !uploadedLinks?.has(r))
      const sharedSet = new Set<string>()
      if (checkRoots.length > 0) {
        const flags = await this.#sharedManyWhole(checkRoots)
        for (let i = 0; i < checkRoots.length; i++) if (flags[i]) sharedSet.add(checkRoots[i]!)
      }
      for (const r of rootHashes) {
        if (sharedSet.has(r)) continue
        const absent = await this.#absentContent(request.logId, [r], uploadedLinks)
        if (absent !== null) throw new Error(`CONTENT_UNAVAILABLE:${absent}`)
      }
    }
    await this.#keepRoots(request.logId, rootHashes)
    // The rest is loose until a root takes it in
    const loose = (await this.#getMany<ContentMark>(nodes.map(n => LogStoreKeys.content(request.logId, n.hash)))).flatMap((m, i) => (m !== null && m[1] === 0 && m[2] === 0 ? [nodes[i]!.hash] : []))
    if (loose.length > 0) this.#put(LogStoreKeys.looseContent(this.#now(), request.logId, loose[0]!), loose)
    return { stored: nodes.length, plainNodes }
  }

  /**
   * The first node under `roots` the log does not hold as content (`putContent`), or null when it
   * holds them all. Leaf nodes (0 links) are marked on upload, and verified roots
   * and their internal subtrees are marked `WHOLE` in `LogStoreKeys.content`, so incremental CoW
   * updates (e.g. a few dirty 4 KiB pages of a Merkle RAM tree) never re-read unchanged leaves or
   * already-complete subtrees. Shared content (`sharedContent`) is checked in batch before per-log
   * CAS storage so OS images, kits, and public parent lineage nodes skip per-key miss I/O.
   */
  async #absentContent(logId: string, roots: readonly string[], uploadedLinks?: ReadonlyMap<string, readonly string[]>): Promise<string | null> {
    if (roots.length === 0) return null
    const uniqueRoots: string[] = []
    const rootSeen = new Set<string>()
    for (const r of roots) {
      if (!rootSeen.has(r)) { rootSeen.add(r); uniqueRoots.push(r) }
    }
    const lost = await this.#lost(logId)
    const nonUploaded = uniqueRoots.filter(r => !uploadedLinks?.has(r))
    const completeRoots = new Set<string>()
    if (nonUploaded.length > 0) {
      const sharedHits = await this.#sharedManyWhole(nonUploaded)
      const checkLocal: string[] = []
      for (let i = 0; i < nonUploaded.length; i++) {
        if (sharedHits[i]) completeRoots.add(nonUploaded[i]!)
        else checkLocal.push(nonUploaded[i]!)
      }
      if (checkLocal.length > 0) {
        const marks = await this.#getMany<ContentMark>(checkLocal.map(h => LogStoreKeys.content(logId, h)))
        for (let i = 0; i < checkLocal.length; i++) {
          if (heldWhole(marks[i]?.[0] ?? ContentState.NONE, checkLocal[i]!, lost)) completeRoots.add(checkLocal[i]!)
        }
      }
    }
    const BATCH = 32
    for (const root of uniqueRoots) {
      if (completeRoots.has(root)) continue
      const seen = new Set<string>([root])
      const todo: string[] = [root]
      const whole = new Map<string, readonly string[]>()
      let at = 0
      while (at < todo.length) {
        const frontier = todo.slice(at, at + BATCH)
        at += frontier.length
        const toLookup = frontier.filter(hash => !uploadedLinks?.has(hash))
        const sharedComplete = new Set<string>()
        const stateByHash = new Map<string, number>()
        if (toLookup.length > 0) {
          const sharedFlags = await this.#sharedManyWhole(toLookup)
          const localLookup: string[] = []
          for (let i = 0; i < toLookup.length; i++) {
            if (sharedFlags[i]) sharedComplete.add(toLookup[i]!)
            else localLookup.push(toLookup[i]!)
          }
          if (localLookup.length > 0) {
            const marks = await this.#getMany<ContentMark>(localLookup.map(hash => LogStoreKeys.content(logId, hash)))
            for (let i = 0; i < localLookup.length; i++) stateByHash.set(localLookup[i]!, marks[i]?.[0] ?? ContentState.NONE)
          }
        }
        const checks = await Promise.all(frontier.map(async hash => {
          const fresh = uploadedLinks?.get(hash)
          if (fresh !== undefined) {
            return { hash, status: 'node' as const, links: fresh, alreadyComplete: fresh.length === 0 }
          }
          if (sharedComplete.has(hash)) {
            return { hash, status: 'complete' as const }
          }
          const held = stateByHash.get(hash) ?? ContentState.NONE
          if (heldWhole(held, hash, lost)) {
            return { hash, status: 'complete' as const }
          }
          if (held === ContentState.NONE || lost.has(hash)) {
            return { hash, status: 'missing' as const }
          }
          const encoded = await this.#cas.getRaw(hash, 'public')
          if (encoded === null) {
            return { hash, status: 'missing' as const }
          }
          return { hash, status: 'node' as const, links: decodeCasNode(encoded).links, alreadyComplete: false }
        }))
        for (const item of checks) {
          if (item.status === 'missing') return item.hash
          if (item.status !== 'node') continue
          if (!item.alreadyComplete) whole.set(item.hash, item.links)
          for (const link of item.links) if (!seen.has(link)) { seen.add(link); todo.push(link) }
        }
      }
      await this.#markWhole(logId, whole)
    }
    return null
  }

  /** Batched shared-content whole-graph check (`sharedContent.holdsManyWhole` when available). */
  async #sharedManyWhole(hashes: readonly string[]): Promise<readonly boolean[]> {
    if (this.#shared === null || hashes.length === 0) return new Array<boolean>(hashes.length).fill(false)
    return this.#shared.holdsManyWhole !== undefined
      ? this.#shared.holdsManyWhole(hashes)
      : Promise.all(hashes.map(hash => this.#shared!.holdsWhole(hash)))
  }

  /**
   * Of `hashes`, the ones whose whole graph the log holds as content: a root or internal subtree
   * whose graph the log was found to hold (`contentComplete`), or one shared content holds whole.
   * A writer asks before it publishes (`LogSession.publishContent`) and sends nothing under a held
   * node. Read-only: runs concurrently outside `#queue` with parallel lookups.
   * Checks `sharedContent` first so OS images, kits, and public parent lineage nodes resolve in
   * batch before querying per-log CAS storage for remaining hashes.
   */
  holdsContent(logId: string, hashes: readonly string[]): Promise<{ readonly held: readonly string[] }> {
    if (!Array.isArray(hashes) || hashes.length > LOG_SERVICE_HOLDS_CONTENT_HASHES) {
      return Promise.reject(new Error('CONTENT_INVALID'))
    }
    const unique: string[] = []
    const seen = new Set<string>()
    for (const hash of hashes) {
      if (typeof hash !== 'string' || !/^[0-9a-f]{64}$/u.test(hash)) return Promise.reject(new Error('CONTENT_INVALID'))
      if (!seen.has(hash)) { seen.add(hash); unique.push(hash) }
    }
    return (async () => {
      await this.#awaitCommitted()
      const loaded = this.#logs.get(logId)
      if (!loaded || loaded.deleted) await this.#run(() => this.#getLog(logId))
      const isHeld = new Array<boolean>(unique.length).fill(false)
      const remainingIndices: number[] = []
      if (this.#shared !== null && unique.length > 0) {
        const sharedFlags = await this.#sharedManyWhole(unique)
        for (let i = 0; i < unique.length; i++) {
          if (sharedFlags[i]) isHeld[i] = true
          else remainingIndices.push(i)
        }
      } else {
        for (let i = 0; i < unique.length; i++) remainingIndices.push(i)
      }
      if (remainingIndices.length > 0) {
        const keys = remainingIndices.map(i => LogStoreKeys.content(logId, unique[i]!))
        const [gone = null, ...rawStates] = await readBytesMany(this.store, [LogStoreKeys.lostContent(logId), ...keys])
        const lost = new Set(gone === null ? [] : decodeRecord<readonly string[]>(gone))
        for (let j = 0; j < remainingIndices.length; j++) {
          const raw = rawStates[j] ?? null
          if (raw !== null && heldWhole(decodeRecord<ContentMark>(raw)[0], unique[remainingIndices[j]!]!, lost)) isHeld[remainingIndices[j]!] = true
        }
      }
      const held: string[] = []
      for (let i = 0; i < unique.length; i++) {
        if (isHeld[i]) held.push(unique[i]!)
      }
      return { held }
    })()
  }

  /**
   * Public content of a log by hash: the nodes held, and the hashes it does not hold. With
   * `encodings: ['deflate-raw']` a node stored compressed comes back as its compressed body
   * (`encodeCasBody`), which the caller inflates and hash-checks; the answer's byte budget counts
   * plain bytes either way. With `closure: true` the answer goes on, while its byte budget lasts,
   * with what the answered nodes link, breadth first (a node after the one linking it), so a
   * reader fetching a whole tree gets it in about one answer per budget; a linked node the log
   * does not hold is left out, never reported absent.
   */
  getContent(
    logId: string,
    hashes: readonly string[],
    options?: { readonly encodings?: readonly string[]; readonly closure?: boolean; readonly signal?: AbortSignal },
  ): Promise<{ readonly nodes: readonly TransferredCasNode[]; readonly absent: readonly string[] }> {
    options?.signal?.throwIfAborted()
    return (async () => {
      await this.#awaitCommitted()
      options?.signal?.throwIfAborted()
      const loaded = this.#logs.get(logId)
      if (!loaded || loaded.deleted) await this.#run(() => this.#getLog(logId))
      if (!Array.isArray(hashes) || hashes.length > 4096) throw new Error('CONTENT_INVALID')
      const compression = acceptsDeflate(options) ? 'deflate-raw' : 'none'
      const nodes: TransferredCasNode[] = []
      const absent: string[] = []
      const sent = new Set<string>()
      const linked: string[] = []
      let bytes = 0, plainBytes = 0
      // The log's own content first, then content shared beyond it (an admitted image)
      // With a closure, the node's links come with its body, from the one read that checks it
      type Got = { readonly body: Uint8Array; readonly plainByteLength: number; readonly links: readonly string[] } | null
      const withLinks = (value: { readonly body: Uint8Array; readonly plainByteLength: number; readonly links?: readonly string[] } | null): Got =>
        value === null ? null : { body: value.body, plainByteLength: value.plainByteLength, links: value.links ?? [] }
      const outcome = (o: TransferOutcome): Got => { if (!o.ok) throw o.error; return withLinks(o.value) }
      const wantsLinks = options?.closure === true
      const transferOptions = wantsLinks ? { links: true } : {}
      // The external image store has no revision signal. Share pending reads there,
      // but never use a log's private grant as evidence that the image contains a hash.
      const readTransfer = async (cas: ContentAddressedStore, batch: readonly string[]): Promise<readonly TransferOutcome[]> => {
        if (batch.length === 0) return []
        const local = cas === this.#cas
        if (local && (cas.readCacheIdentity !== this.#transferIdentity || cas.sweepEpoch !== this.#transferEpoch)) {
          this.#invalidateTransfers()
          this.#transferIdentity = cas.readCacheIdentity
          this.#transferEpoch = cas.sweepEpoch
        }
        const generation = this.#transferGeneration
        const prefix = `${local ? generation : 'shared'}:${compression}:${wantsLinks ? 1 : 0}:`
        const out = new Array<Promise<TransferOutcome>>(batch.length)
        const missing: string[] = []
        const indices: number[] = []
        for (const [i, hash] of batch.entries()) {
          const key = prefix + hash
          const hit = local ? this.#transferCacheGet(key) : undefined
          const pending = this.#pendingTransfers.get(key)
          if (hit !== undefined) out[i] = Promise.resolve({ ok: true, value: hit })
          else if (pending) out[i] = pending
          else { missing.push(hash); indices.push(i) }
        }
        if (missing.length) {
          const fresh = cas.getTransferBodies(missing, compression, transferOptions)
          for (const [j, hash] of missing.entries()) {
            const key = prefix + hash
            const read = fresh.then(results => {
              const result = results[j]!
              if (local && generation === this.#transferGeneration && result.ok && result.value !== null) {
                this.#transferCacheSet(key, withLinks(result.value)!)
              }
              return result
            }).finally(() => { this.#pendingTransfers.delete(key) })
            this.#pendingTransfers.set(key, read)
            out[indices[j]!] = read
          }
        }
        return Promise.all(out)
      }
      /**
       * Read `batch` in one go: shared immutable content first (zero child-store 404 misses on
       * forks and host-admitted images), then one batched grant check (`getMany`) and batch read
       * from this log's own store for whatever remains. Each hash has its own outcome.
       */
      const lookupMany = (batch: readonly string[]): Map<string, Promise<Got>> => {
        const resolved = (async () => {
          options?.signal?.throwIfAborted()
          const sharedOut = new Map<string, TransferOutcome>()
          if (this.#shared !== null) {
            const theirs = await readTransfer(this.#shared.cas, batch)
            batch.forEach((hash, i) => {
              const item = theirs[i]!
              if (!item.ok || item.value !== null) sharedOut.set(hash, item)
            })
          }
          options?.signal?.throwIfAborted()
          const unshared = this.#shared === null ? batch : batch.filter(hash => !sharedOut.has(hash))
          const own = new Map<string, TransferOutcome>()
          if (unshared.length > 0) {
            const marks = await readBytesMany(this.store, unshared.map(hash => LogStoreKeys.content(logId, hash)))
            options?.signal?.throwIfAborted()
            const owned = unshared.filter((_, i) => marks[i] !== null && decodeRecord<ContentMark>(marks[i]!)[0] !== ContentState.NONE)
            if (owned.length > 0) {
              const mine = await readTransfer(this.#cas, owned)
              owned.forEach((hash, i) => own.set(hash, mine[i]!))
              const gone = owned.filter((_, i) => { const item = mine[i]!; return item.ok && item.value === null })
              if (gone.length > 0) await this.#run(() => this.#loseContent(logId, gone)).catch(() => undefined)
            }
          }
          return { sharedOut, own }
        })()
        const out = new Map<string, Promise<Got>>()
        for (const hash of batch) {
          const got = resolved.then(({ sharedOut, own }) => {
            const sharedItem = sharedOut.get(hash)
            if (sharedItem !== undefined) return outcome(sharedItem)
            const item = own.get(hash)
            return item === undefined ? null : outcome(item)
          })
          got.catch(() => {})
          out.set(hash, got)
        }
        return out
      }
      // Reads go out in batches from the node the answer takes next when it is not read yet: a
      // store a round trip away (a host's object store) is read in a few round trips, a batch in
      // one call (`getMany`), while the answer is still made one node after another, so it is the
      // same nodes in the same order with the same cut-off. A batch is LOG_SERVICE_CONTENT_READ_AHEAD
      // nodes until the answer has taken that many; then what the budget has left, by the nodes
      // taken so far, and half as much again (at most LOG_SERVICE_CONTENT_READ_AHEAD_MAX), so a
      // 2 MiB answer of nodes of varied sizes is mostly two batches (the margin is what a third
      // round trip would cost). A read the answer never reaches (past its budget) is dropped, its
      // failure too.
      const reads = new Map<string, Promise<Got>>()
      const readAhead = (upcoming: readonly string[], from: number) => {
        if (reads.has(upcoming[from]!)) return
        const left = nodes.length < LOG_SERVICE_CONTENT_READ_AHEAD ? LOG_SERVICE_CONTENT_READ_AHEAD
          : Math.ceil(Math.min((LOG_SERVICE_CONTENT_BATCH_BYTES - bytes) / bytes, (LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES - plainBytes) / plainBytes) * nodes.length * 3 / 2)
        const size = Math.min(LOG_SERVICE_CONTENT_READ_AHEAD_MAX, Math.max(LOG_SERVICE_CONTENT_READ_AHEAD, left))
        const batch: string[] = []
        for (let at = from; at < upcoming.length && batch.length < size; at++) {
          const hash = upcoming[at]!
          if (sent.has(hash) || reads.has(hash) || batch.includes(hash) || typeof hash !== 'string' || !/^[0-9a-f]{64}$/u.test(hash)) continue
          batch.push(hash)
        }
        if (batch.length > 0) for (const [hash, got] of lookupMany(batch)) reads.set(hash, got)
      }
      const add = async (hash: string): Promise<'added' | 'absent' | 'full'> => {
        if (!reads.has(hash)) for (const [h, got] of lookupMany([hash])) reads.set(h, got)
        const got = await reads.get(hash)!
        options?.signal?.throwIfAborted()
        if (got === null) return 'absent'
        if (nodes.length > 0 && (bytes + got.body.byteLength > LOG_SERVICE_CONTENT_BATCH_BYTES ||
          plainBytes + got.plainByteLength > LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES)) return 'full'
        // The transport may mutate or transfer the returned buffer.
        nodes.push({ hash, encoded: new Uint8Array(got.body), partition: 'public' })
        sent.add(hash)
        bytes += got.body.byteLength
        plainBytes += got.plainByteLength
        if (options?.closure === true) for (const link of got.links) if (linked.length < 16 * LOG_SERVICE_CONTENT_CLOSURE_NODES) linked.push(link)
        return 'added'
      }
      for (const [index, hash] of hashes.entries()) {
        if (typeof hash !== 'string' || !/^[0-9a-f]{64}$/u.test(hash)) throw new Error('CONTENT_INVALID')
        if (sent.has(hash)) continue
        readAhead(hashes, index)
        const added = await add(hash)
        if (added === 'absent') absent.push(hash)
        if (added === 'full') return { nodes, absent }
      }
      // Bounded by the byte budget, and by the node count a 2 MiB answer of small nodes reaches.
      for (let at = 0; at < linked.length && nodes.length < hashes.length + LOG_SERVICE_CONTENT_CLOSURE_NODES; at++) {
        const hash = linked[at]!
        if (sent.has(hash)) continue
        readAhead(linked, at)
        if (await add(hash) === 'full') break
      }
      return { nodes, absent }
    })()
  }

  hasCasNode(hash: string): Promise<boolean> {
    return this.#run(async () => (await this.store.get(`cas/pub/${hash}`)) !== null)
  }

  // ── Live signals: ephemeral messages between a log's readers, relayed and never stored ──

  readonly #signalRings = new Map<string, SignalRing>()
  /**
   * Called with every signal relayed, so a host can push it to listeners it holds (hibernating
   * WebSockets, say) instead of their polling.
   */
  signalListener: ((logId: string, signal: RelayedSignal) => void) | null = null
  /**
   * Called after each authority fact settles, with the registers before and after it: an operator
   * serves what they name (a page host serves each branch's `releases`).
   */
  authorityListener: ((logId: string, change: AuthorityChange) => void) | null = null
  /** A log's current authority registers (an operator reads releases and routes from them). */
  async authorityRegisters(logId: string): Promise<AuthorityRegisters> {
    return (await this.#getLog(logId)).authority
  }

  /** Operator: a log's genesis, whoever reads the log (`genesisOf` asks who does). */
  async heldGenesis(logId: string): Promise<DomainLogGenesis> {
    return (await this.#getLog(logId)).genesis
  }

  /**
   * Operator: the pictures beside the newest checkpoints of a log's public domains, to go into the page itself: it then draws
   * before it has asked for anything (`openPictures({ published })`). Null where there is none.
   */
  async publishedPictures(logId: string): Promise<PictureSet | null> {
    const log = await this.#getLog(logId), { genesis } = log
    const pictures = await Promise.all(genesis.domains.filter(({ domain }) => isOpen(genesis, domain)).map(async ({ domain }) => {
      const checkpoint = this.#standing(log, await this.#get<LogCheckpoint>(EntryKeys.checkpoint(logId, domain)))
      return checkpoint?.picture === undefined ? null : signedPicture(checkRoot(signersOf(logId, log.authority), domain, checkpoint.votes, await this.#keysOfShown(logId, checkpoint.votes)), logId, domain, checkpoint.picture,
        ref => readBlobDag(this.#cas, contentRootOf(ref), 'public', { maxBytes: PICTURE_MAX_BYTES }).catch(() => null))
    }))
    const found = pictures.filter(picture => picture !== null)
    return found.length === 0 ? null : { by: 'page', pictures: found }
  }

  #ring(logId: string): SignalRing {
    let ring = this.#signalRings.get(logId)
    if (ring === undefined) {
      ring = { id: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(8))), seq: 0, items: [], nonces: new Map(), chains: new Map() }
      this.#signalRings.set(logId, ring)
    }
    const cutoff = this.#now() - SIGNAL_TTL_MS
    while (ring.items.length > 0 && (ring.items.length > SIGNAL_RING_SIZE || ring.items[0]!.sentAtMs < cutoff)) ring.items.shift()
    for (const [nonce, at] of ring.nonces) if (at < this.#now() - REQUEST_FRESHNESS_MS) ring.nonces.delete(nonce)
    for (const [key, chain] of ring.chains) if (chain.expiresAtMs <= this.#now()) ring.chains.delete(key)
    return ring
  }

  /**
   * Readers use signals. On a log whose signal domain is public, anyone no ban holds back
   * (`isBannedSigner`) may listen, and such a guest may send where guests may write: anyone where anyone may, or a signed-in guest within the window of the sign-in its
   * accepted facts carried (`guestMaySignal`).
   */
  async #canUseSignals(log: HostLogState, principalHex: PrincipalId, action: 'signal' | 'signal_poll'): Promise<boolean> {
    if (action === 'signal_poll' || !this.#hearsSignals(log, principalHex) || this.#allows(log, principalHex, 'read', log.genesis.logId)) return this.#hearsSignals(log, principalHex)
    const held = await this.#get<SignedInGuest>(EntryKeys.signedInGuest(log.genesis.logId, principalHex))
    return guestMaySignal(log.authority, principalHex, held, this.#now())
  }

  #hearsSignals(log: HostLogState, principalHex: PrincipalId): boolean {
    return !this.#isSuspended(log, principalHex) && (this.#allows(log, principalHex, 'read', log.genesis.logId) ||
      // A ban comes before any guest rule, `@anyone` included
      (domainLabel(logSignalDomain(log.genesis)) === 'public' && !isBannedSigner(log.authority, principalHex)))
  }

  /** A signed request to the relay: fresh, not replayed (nonces kept in memory only), and the signer may use signals. */
  async #checkSignalRequest(request: SignedHostRequest, action: 'signal_poll'): Promise<{ readonly signerHex: PrincipalId; readonly ring: SignalRing }> {
    if (request === null || typeof request !== 'object' || request.action !== action) throw new Error('SIGNAL_REQUEST_INVALID')
    const log = await this.#getLog(request.logId)
    if (this.#requestProblem(request, action, log.genesis.logId) !== null) throw new Error('SIGNAL_REQUEST_INVALID')
    if (!Number.isFinite(request.issuedAtMs) || Math.abs(this.#now() - request.issuedAtMs) > REQUEST_FRESHNESS_MS) throw new Error(`SIGNAL_REQUEST_STALE:${this.#now()}`)
    const signerHex = idOf(request.signer)
    if (!await this.#canUseSignals(log, signerHex, action)) throw new Error('SIGNAL_UNAUTHORIZED')
    const ring = this.#ring(request.logId)
    const nonceKey = `${signerHex}:${request.nonce}`
    if (ring.nonces.has(nonceKey)) throw new Error('SIGNAL_REQUEST_REPLAYED')
    ring.nonces.set(nonceKey, request.issuedAtMs)
    return { signerHex, ring }
  }

  /**
   * Relay a signed signal frame (`log-signal-frame.ts`) to the log's other readers (or to one,
   * `to`: its key id). The frame authenticates the request: it is signed by its author (named by key
   * id: `SIGNAL_AUTHOR_UNKNOWN` when that key isn't here) and bound to this log, its topic, its
   * recipient, a per-session sequence and its issue time, so the sender signs once rather than a
   * frame and a request around it. Replays inside the freshness window are refused.
   */
  async relaySignalFrame(logId: string, frame: Uint8Array, to: string | null = null, keys: readonly WholeKey[] = []): Promise<{ readonly ring: string; readonly seq: number }> {
    const { author, topic, ring } = await this.#run(async () => {
      const log = await this.#getLog(logId)
      if (isPresenceTick(frame)) return this.#checkPresenceTick(log, frame, to)
      // On a private log no answer tells a stranger which it was, a frame under a wrong name or one that names nobody here
      if (!Array.isArray(keys) || keys.length > 1) throw new Error('SIGNAL_REQUEST_INVALID')
      let f: LogSignalFrame, keyOf = keysBeside(keys)
      const sentKey = (id: PrincipalId) => keysBeside(keys)(id)
      for (let looked = false; ; looked = true) {
        try { f = checkLogSignalFrame(decodeLogSignalFrame(frame, logId, keyOf)); break } catch (error) {
          if (!(error instanceof LogSignalAuthorUnknownError)) throw new Error(isOpen(log.genesis) ? 'SIGNAL_REQUEST_INVALID' : 'SIGNAL_AUTHOR_UNKNOWN', { cause: error })
          const known = looked ? undefined : (await this.#keysOf(logId, [error.keyId])).get(error.keyId)
          if (known === undefined) throw new Error('SIGNAL_AUTHOR_UNKNOWN', { cause: error })
          keyOf = () => known.key
        }
      }
      if (!await this.#canUseSignals(log, f.author, 'signal')) throw new Error('SIGNAL_UNAUTHORIZED')
      // Read on this service's clock as a member reads it (`signalClockOffset`): a sender whose clock
      // is off by up to the request freshness is relayed, an old frame is not
      const offset = signalClockOffset(f, this.#now())
      if (offset === null) throw new Error(`SIGNAL_REQUEST_STALE:${this.#now()}`)
      // An addressed frame goes to the one it names; a group frame may be handed to any one member
      if (to !== null && (!isPrincipalId(to) || !await this.#canUseSignals(log, to, 'signal_poll')) || (f.to !== null && f.to !== to)) throw new Error('SIGNAL_RECIPIENT_INVALID')
      // Only now: a stranger's keys would push out those that are needed
      const place = LogStoreKeys.key(logId, f.author), key = sentKey(f.author)
      if (key !== null && !this.#knownKeys.has(place)) this.#rememberKey(place, { key, first: null, stored: false })
      const ring = this.#ring(logId)
      const replayKey = `frame:${f.id}`
      if (ring.nonces.has(replayKey)) throw new Error('SIGNAL_REQUEST_REPLAYED')
      ring.nonces.set(replayKey, f.issuedAtMs)
      // A presence frame that anchors a hash chain: its ticks are checked against it from now on
      if (f.chain !== undefined) {
        if (ring.chains.size >= SIGNAL_CHAINS_MAX) ring.chains.delete(ring.chains.keys().next().value!)
        const key = `${f.author}:${f.session}`
        ring.chains.delete(key)
        const local = atReceiverClock(f, offset)
        ring.chains.set(key, { author: f.author, issuedAtMs: local.issuedAtMs, expiresAtMs: local.expiresAtMs, steps: f.chain.steps, stepMs: f.chain.stepMs, step: 0, value: hexToBytes(f.chain.head) })
      }
      return { author: f.author, topic: f.topic, ring }
    })
    ring.seq += 1
    // The frame names its author, and nobody trusts these fields
    ring.items.push({ seq: ring.seq, from: author, to, topic, payload: { f: frame }, sentAtMs: this.#now() })
    if (ring.items.length > SIGNAL_RING_SIZE) ring.items.shift()
    this.#emitSignal(logId, ring.items[ring.items.length - 1]!)
    return { ring: ring.id, seq: ring.seq }
  }

  /**
   * A presence tick (`encodePresenceTick`) relayed like a frame: unsigned, it is taken only for a
   * chain whose signed anchor this relay carried, at a step after the last it took, due within the
   * request freshness window, that hashes back to that step. A relay that lost the chain (it
   * restarted, or the anchor aged out) answers `SIGNAL_CHAIN_UNKNOWN` and the sender anchors anew.
   */
  async #checkPresenceTick(log: HostLogState, bytes: Uint8Array, to: string | null): Promise<{ readonly author: PrincipalId; readonly topic: string; readonly ring: SignalRing }> {
    let tick: PresenceTick
    try { tick = decodePresenceTick(bytes, log.genesis.logId) } catch (error) { throw new Error('SIGNAL_REQUEST_INVALID', { cause: error }) }
    if (to !== null) throw new Error('SIGNAL_RECIPIENT_INVALID')
    const ring = this.#ring(log.genesis.logId)
    const key = `${tick.authorKeyId}:${tick.session}`
    const chain = ring.chains.get(key)
    const now = this.#now()
    if (chain === undefined || chain.expiresAtMs <= now) throw new Error('SIGNAL_CHAIN_UNKNOWN')
    if (tick.step <= chain.step) throw new Error('SIGNAL_REQUEST_REPLAYED')
    const at = chain.issuedAtMs + tick.step * chain.stepMs
    if (tick.step > chain.steps || Math.abs(now - at) > REQUEST_FRESHNESS_MS) throw new Error(`SIGNAL_REQUEST_STALE:${this.#now()}`)
    if (!checkPresenceChain(chain.value, chain.step, tick.value, tick.step)) throw new Error('SIGNAL_REQUEST_INVALID')
    if (!await this.#canUseSignals(log, chain.author, 'signal')) throw new Error('SIGNAL_UNAUTHORIZED')
    chain.step = tick.step
    chain.value = tick.value
    return { author: chain.author, topic: LOG_PRESENCE_TOPIC, ring }
  }

  /** In-process signal streams (`watchSignals`): each hears what is relayed after its request for it. */
  readonly #watchers = new Set<{ readonly logId: string; readonly signerHex: PrincipalId; readonly push: (signal: RelayedSignal) => void }>()

  /** A relayed signal to the host's listener and to in-process watchers: a change notice as each watcher may see it (`#signalFor`). */
  #emitSignal(logId: string, signal: RelayedSignal): void {
    try {
      this.signalListener?.(logId, signal)
    } catch {
      // A host's push failure is its own
    }
    const log = this.#logs.get(logId)
    for (const w of this.#watchers) {
      if (w.logId !== logId || signal.from === w.signerHex || (signal.to !== null && signal.to !== w.signerHex)) continue
      // Who was removed since hears no more, also of that
      if (log === undefined || log.deleted) { if (signal.topic === LOG_CHANGED_SIGNAL) w.push(signal) } else if (this.#hearsSignals(log, w.signerHex)) w.push(this.#signalFor(log, w.signerHex, signal))
    }
  }

  /** A change notice as `principalHex` may see it: whole for a reader of the log, `noticeForGuest` otherwise. */
  #signalFor(log: HostLogState, principalHex: PrincipalId, signal: RelayedSignal): RelayedSignal {
    if (signal.topic !== LOG_CHANGED_SIGNAL || signal.payload === null || this.#allows(log, principalHex, 'read', log.genesis.logId)) return signal
    return { ...signal, payload: noticeForGuest(signal.payload as LogChangeNotice) }
  }

  /**
   * A signal stream in process (a host across a network serves one over a socket instead): checks
   * the signed `signal_poll` request, answers the signals not yet heard, then pushes each signal
   * relayed for the listener until `signal` aborts. A refusal rejects.
   */
  async watchSignals(
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number }>,
    onSignals: (batch: { readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }) => void,
    signal: AbortSignal,
  ): Promise<void> {
    if (signal.aborted) return
    const first = await this.authorizeSignalWatch(request)
    if (signal.aborted) return
    let cursor = first.cursor
    const watcher = {
      logId: request.logId, signerHex: first.signerHex,
      push: (item: RelayedSignal) => {
        cursor = Math.max(cursor, item.seq)
        const batch = { ring: first.ring, cursor, signals: [item] }
        // Delivered after the relay call returns, as a socket would
        queueMicrotask(() => { if (!signal.aborted) onSignals(batch) })
      },
    }
    this.#watchers.add(watcher)
    try {
      onSignals({ ring: first.ring, cursor: first.cursor, signals: first.signals })
      // The listener may stop on its first batch
      if (!signal.aborted) await new Promise<void>(resolve => signal.addEventListener('abort', () => resolve(), { once: true }))
    } finally {
      this.#watchers.delete(watcher)
    }
  }

  /**
   * Operator: check a listener's signed `signal_poll` request (the first frame of a signal socket)
   * and answer the signals it has not seen. The host then pushes it the signals `signalListener`
   * reports that are addressed to it: not `from` it, and `to` none or it. `signerHex` is the
   * id of its key, for `canReadLog` too.
   */
  async authorizeSignalWatch(
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number }>,
  ): Promise<{ readonly signerHex: PrincipalId; readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }> {
    const { signerHex, ring } = await this.#run(() => this.#checkSignalRequest(request, 'signal_poll'))
    const body = (request.body ?? {}) as { ring?: unknown; after?: unknown }
    const after = body.ring === ring.id && typeof body.after === 'number' && Number.isSafeInteger(body.after) ? body.after : 0
    const signals = ring.items.filter(i => i.seq > after && i.from !== signerHex && (i.to === null || i.to === signerHex))
    return { signerHex, ring: ring.id, cursor: ring.seq, signals }
  }

  /** Operator: whether `principalHex` may still receive signals on `logId` (a host re-checks pushed listeners). */
  async canReadLog(logId: string, principalHex: PrincipalId): Promise<boolean> {
    return this.#run(async () => this.#canUseSignals(await this.#getLog(logId), principalHex, 'signal_poll'))
  }

  /**
   * Operator: a signal `signalListener` reported, as the host pushes it to `principalHex`'s socket:
   * `null` when it may no longer receive signals on `logId`; a change notice without what only
   * readers of the log may learn (`noticeForGuest`) when it may not read the log.
   */
  async signalFor(logId: string, principalHex: PrincipalId, signal: RelayedSignal): Promise<RelayedSignal | null> {
    return this.#run(async () => this.#pushedSignal(await this.#getLog(logId), principalHex, signal))
  }

  async #pushedSignal(log: HostLogState, principalHex: PrincipalId, signal: RelayedSignal): Promise<RelayedSignal | null> {
    return await this.#canUseSignals(log, principalHex, 'signal_poll') ? this.#signalFor(log, principalHex, signal) : null
  }

  /**
   * Operator: the same checks as signalFor for every intended listener, in input order.
   * One push reads one authority head. Recheck on every push, and fail closed for an
   * individual listener if its account lookup fails. Hosts still select recipients by key id.
   */
  async signalForMany(logId: string, principals: readonly PrincipalId[], signal: RelayedSignal): Promise<readonly (RelayedSignal | null)[]> {
    if (!principals.length) return []
    const listeners = [...principals]
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const views = await Promise.all(listeners.map(key => this.#pushedSignal(log, key, signal).catch(() => null)))
      // #signalFor has exactly two non-null views, the original and the
      // public projection. Preserve object identity for one encoding per view.
      const guest = views.find(view => view !== null && view !== signal)
      return guest ? views.map(view => view === null || view === signal ? view : guest) : views
    })
  }

}

/** What a log's next change notice names (`LogService.#announced`). */
interface Announced {
  /** `bytes`: of the entries and of `keyed`, the authors whose keys are beside the first of theirs. */
  publicBatch?: { domain: string; entries: GivenEntry[]; said: LogEntry[]; bytes: number } | null
  inlineNodes?: Map<string, Uint8Array>
  entries: string[] | null
  sealed: Map<string, string[]> | null
  sealedCount: number
  lockboxes: boolean
  votes: boolean
}

interface SignalRing {
  readonly id: string
  seq: number
  readonly items: RelayedSignal[]
  readonly nonces: Map<string, number>
  /** Presence chains anchored through this relay, by `keyId:session` (in memory, like the ring). */
  readonly chains: Map<string, RelayedChain>
}

interface RelayedChain {
  readonly author: PrincipalId
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly steps: number
  readonly stepMs: number
  step: number
  value: Uint8Array
}

/** Presence chains a log's relay follows at once (the oldest gives way). */
const SIGNAL_CHAINS_MAX = 4096

/** Signals a log's relay holds at most, and for how long. */
export const SIGNAL_RING_SIZE = 512

export const SIGNAL_TTL_MS = 120_000

type AnyFunction = (...args: never[]) => unknown

/** A log service in process (`LogService`) or across a network (`connectLogService`). */
export type LogServiceApi = {
  readonly [K in LogServiceMethod]: LogService[K] extends AnyFunction
    ? (...args: Parameters<LogService[K]>) => ReturnType<LogService[K]> | Promise<Awaited<ReturnType<LogService[K]>>>
    : never
} & {
  /** Whom requests over this connection are made out to (`SignedHostRequest.to`): the web origin it goes to, or in process the short name of the service's key. */
  readonly address: string
  /**
   * Relay a signed signal frame (`LogService.relaySignalFrame`). Across a network it goes on the
   * open signal stream, never by request. A connection without signals has neither this nor
   * `watchSignals`: its sessions sync facts only.
   */
  readonly relaySignalFrame?: (logId: string, frame: Uint8Array, to?: string | null, keys?: readonly WholeKey[]) => Promise<{ readonly ring: string; readonly seq: number }>
  /**
   * The signal stream (a hibernating WebSocket to the service; in process, the service's own
   * listener): sends the signed `signal_poll` request, then calls `onSignals` for each batch until
   * `signal` aborts or the stream ends (resolving) or fails (rejecting). A session whose stream is
   * down waits and opens another; its links carry signals among members meanwhile.
   */
  readonly watchSignals?: (
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number }>,
    onSignals: (batch: { readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }) => void,
    signal: AbortSignal,
  ) => Promise<void>
  /**
   * Stream a single public CAS blob, `chronolog-blob/v1` DAG, `MerklePageFile` image, or generic
   * `CLPK` v1 CAS subgraph pack (`mediaType: 'pack'`) rooted at `rootHash` as one immutable HTTP
   * response. Callers MUST cryptographically verify streamed bytes against `rootHash` before use.
   * Returns `null` when the host does not serve blob streams or the root is absent.
   */
  readonly fetchBlob?: (
    logId: string,
    rootHash: string,
    options?: {
      readonly mediaType?: 'wasm' | 'octet-stream' | 'pack'
      readonly encoding?: 'gzip'
      readonly signal?: AbortSignal
    },
  ) => Promise<Response | null>
}
