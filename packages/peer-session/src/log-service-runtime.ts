import { assertGenesisRecords, domainLabel } from './domain-records.js'
import { evaluateLogAuthority, isWellFormedObservationCut, logTimeKey, validLogEntry, verifyExportedViewCutQuorum, type ExportedViewCut, type QuorumState } from './log-entries.js'
import { deriveInitialQuorumFromGenesis } from './release-track.js'
import { verifyReleaseObservation } from './release-observation.js'
import { DEFAULT_SETTLEMENT, resolveSettlement, type ResolvedSettlement } from './log-anchors.js'
import { MAX_KEYS_ASKED, type WholeKey } from './log-keys.js'
import { KEY_SCHEME, assertKnownOptions, bytesToHex, compareBytes, hexToBytes, optionKeys, perfCount, perfMax, sha256Sync, throwHostFault, utf8, isPrincipalId, principalOf, type KeyHex, type PrincipalId, sameStep, type StepName } from '@chronolog/canonical'
import { LOG_PRESENCE_TOPIC, logSignalDomain } from './log-signals.js'
import type { ReferenceResult } from '@chronolog/datalog'
import { computeFactId, decodeAnyEntry, encodeKernelCbor, entryId, entryRoot, importedFactOf, voteParts, type EntryHead, type EntryPart, verifyEnvelopeOuter, validateDeclaredContent, flowRulePermitsRead, verifySignedFact, type EncryptedFactEnvelope, type FactPart, type FactLabel, type NegentropyMessage, type SignedFact } from '@chronolog/kernel'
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
import { createAuthorityFact, domainFactKey, factsNamedIn, historyRetentionOf, isBannedSigner, applyAuthorityFact, epochReaderExpired, partToAssertion, prepareAuthorityHooks, AUTHORITY_DOMAIN, AuthorityRegisters, evaluateAuthority, authorityStateOf, capable, deviceSubjectOf, opensGuestWrites, opensWrites, signsAs, signJoinAttestation, canonicalOrgGroups, validOrgGroups, MAX_ATTESTED_GROUPS, type JoinAttestation, verifyHostRequestSignature, guestStanding, guestContentStanding, isJoined, guestLimitsOf, canDecideDerivation, credentialOf, type HostRequestAction, type SignedHostRequest, laterSignedInGuest, guestMaySignal, signedInGuestOf, type SignedInGuest, mayRemove, mayRestore, viewSigners } from './datalog-authority.js'
import { registerRowAt, registerRowChanges, registerRowPath, registersFromRows } from './authority-index.js'
import { resourceTarget } from './log-authority-view.js'
import { accountSubject, can as canOn, PAGE } from '@chronolog/authority'
import { declaredContent } from './log-programs.js'
import { GENESIS_POSITION } from './domain-records.js'
import { entryHolds, entryRow, votedOn, votesDomain, votesRecord } from './entry-log.js'
import { LISTED_AT_ONCE, signVote, type OwnVote } from './own-votes.js'
import { domainFinalityAt, registryAt } from './datalog-authority.js'
import { inCircle } from './circles.js'
import { rootNamed, signersOf } from './signed-root.js'
import { checkRoot } from '@chronolog/state-tree/path-check'
import { MAX_SIGNERS } from '@chronolog/authority'
import { isSeatGroup } from './authority-seats.js'
import { seatBoxProblem, seatNames } from './seat-secrets.js'
import { laneSegments, SessionLanes, type LaneSegment } from './log-session-lane.js'
import { isSequencePolicy, packCertificate, sequenceBatchDigest, sequenceMembers, unpackCertificate, type PackedCertificate, type SequenceCertificate } from './settled-sequence.js'
import { NOTICE_RESULT_BYTES, NOTICE_RESULT_COUNT, packResults, packResultsFromNodes, type ResultNode } from './log-result-nodes.js'
import { encodeLogWire } from './log-wire.js'
import { NegentropyIndex } from './negentropy-index.js'
import type { AuthorityChange, GivenEntry, JointEntry, SubmitTogetherResult, DomainRecord, DomainLogGenesis, StoredLogEntry, LogCheckpoint, PublishedCheckpoint, PullAfterResponse, BootRequest, BootCheckpoint, BootResponse, PublishedExportView, ExportedViewPage, ExportedViewLookupBundle, ExportedViewRangeBundle, SubmitEntryResult, RestoreStep, RestoreProgress, RestorePage, TransferredCasNode, PutContentRequest, PendingEntry, RelayedSignal, LogServiceInfo, OpenLogParams, AuthorityFactResult, CertificatePage } from './log-session-types.js'
import {
  type LogPrincipalIdentity,
  createLogIdentity,
  type GroupLockbox,
  pseudonymHash,
} from './log-session-identity.js'
import { assertCreatorKey, assertForkBaseBeforeGenesis, familyAdmission, targetMatchesLog, authorityGenesisOf, isOpen, logRecordsOf, genesisRecordOf, finalityOf, genesisRegistersOf } from './log-session-genesis.js'
import { standingOf, type LogStanding } from './authority-standing.js'
import { MAX_LOCKBOX_PRESENCE, MAX_EXPORTED_VIEW_READ, EXPORTED_VIEW_PAGE_BYTES, RESTORE_PAGE_ENTRIES, DEFAULT_INGRESS_WINDOW_MS, REQUEST_FRESHNESS_MS, PULL_PAGE_ENTRIES, BOOT_DELTA_ENTRIES, SUBMIT_BATCH_ENTRIES, LOG_BATCH_BYTES, acceptsDeflate, LOG_SERVICE_CONTENT_BATCH_BYTES, LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES, LOG_CHANGED_SIGNAL, LOG_SERVICE_CONTENT_CLOSURE_NODES, LOG_SERVICE_CONTENT_READ_AHEAD, LOG_SERVICE_CONTENT_READ_AHEAD_MAX, LOG_SERVICE_HOLDS_CONTENT_HASHES, NOTICE_MAX_ENTRIES, PUT_CERTIFICATES_BATCH, noticeTag, noticeForGuest, type LogChangeNotice, errorMessage } from './log-session-wire-limits.js'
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
}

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
  /** Its last vote, which the next one names. */
  readonly after: string | null
  readonly lastAtMs: number | null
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
}
/** A domain of a log this service votes in: how long a fact of it waits, and the policy this service votes by (null: others do). */
interface VotedDomain { readonly domain: string; readonly windowMs: number; readonly signs: ResolvedSettlement | null }
const NO_DUTY: VoteDuty = { after: null, lastAtMs: null, closed: -1, cursor: '', deferred: [], hidden: [], closeAtMs: null }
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

/** The content a stored entry declares (`declaredContent`; a sealed one's rides in clear on its envelope). */
function entryContent(entry: StoredLogEntry): readonly string[] {
  return entry.publicFact !== undefined ? declaredContent(entry.publicFact) : entry.encryptedEnvelope?.content ?? []
}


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

/** Where a reader stands: the store that said so (`StoredLogMeta.store`), and a place in the order things were stored, or first in the order of their times. */
const CURSOR = /^([0-9a-f]{8})\.(?:s(\d{15})|t(\d{15})\.(\d{15}-(?:[0-9a-f]{64}|~)))$/u
const newStoreName = (): string => bytesToHex(crypto.getRandomValues(new Uint8Array(4)))
/** The requests that only read. */
const READS: Readonly<Record<HostRequestAction, boolean>> = {
  read: true, standing: true, fetch_lockbox: true, list_lockboxes: true, lockbox_presence: true,
  // It opens a stream, and its relay remembers it (`#checkSignalRequest`)
  signal_poll: false,
  store_lockboxes: false, publish_checkpoint: false, publish_export: false, delete_log: false, restore_log: false, put_content: false,
}

/** The author time an entry shows, or null when its envelope hides it. */
function shownAuthorTime(entry: Partial<StoredLogEntry>): number | null {
  const t = entry.entry === undefined ? entry.publicFact?.authorTime ?? entry.encryptedEnvelope?.authorTime : entry.authorTime
  return typeof t === 'number' && Number.isSafeInteger(t) && t >= 0 ? t : null
}

/** An entry's own id, whatever copy this is, in hex. */
function ownId(bytes: Uint8Array): string {
  const entry = decodeAnyEntry(bytes)
  return bytesToHex(entryId(entry.head, 'sealing' in entry ? entry.root : entryRoot(entry.seed, entry.parts)))
}

/** One of a call's entries: a fact, a sealed one, or an entry of a domain of votes with its author's key. */
type SubmitItem = { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope } & Partial<GivenEntry>

/** A `submitEntries` call waiting in its domain's queue. */
interface SubmitWaiter {
  readonly items: readonly SubmitItem[]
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
   * requests signed by their devices and writes they author are refused at once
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
const LOG_SERVICE_OPTIONS = optionKeys<LogServiceOptions>()(['identity', 'store', 'now', 'origins', 'suspendedAccount', 'batchWindowMs', 'prefetch', 'autoVote', 'sharedContent', 'authorityCache'])

/**
 * The service stores and relays signed facts and serves content, checkpoints and views. It
 * orders nothing and finalizes nothing: readers fold facts in authored order and decide finality from
 * the votes of the voters its settlement policy names (docs/FINALITY.md). The service votes itself
 * only where the policy names its key; its storage sequence is an unsigned paging cursor.
 */
/** An `execution` claim part (`buildClaimPart`): only a holder of `decide` may submit one. */
function isExecutionClaimPart(part: FactPart): boolean {
  return part.kind === 'assertion' && part.relation === 'claim' && Array.isArray(part.tuple) && part.tuple[0] === 'execution'
}

/**
 * Whether the author of `fact` may sign its execution claims: `decide` on the page under the
 * latest authority, judged at the fact's author time (by the credential it carries, for a key that
 * has not joined). Replicas judge each claim exactly so (`claimAllowed`, log-session-derivations.ts).
 * A member's fact is taken whatever its claims (replicas keep its command and ignore a claim it may
 * not sign); a key that has not joined is refused a claim it may not sign (`#guestOf`).
 */
function claimsDecided(log: HostLogState, fact: SignedFact): boolean {
  return canDecideDerivation(authorityGenesisOf(log.genesis), log.authority, idOf(fact.author), { fact, timeMs: fact.authorTime ?? 0 })
}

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
  /** The next voting pass scheduled per log (`#scheduleVote`). */
  readonly #voteTimers = new Map<string, { readonly at: number; readonly timer: ReturnType<typeof setTimeout> }>()

  constructor(options?: LogServiceOptions) {
    assertKnownOptions(options, LOG_SERVICE_OPTIONS, 'LogService')
    this.#now = options?.now ?? Date.now
    this.#autoVote = options?.autoVote ?? true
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
    return version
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
      if (batch && batch.facts.length === announced?.entries?.length) {
        const remaining = Math.min(NOTICE_RESULT_BYTES, Math.max(0, 48 * 1024 - batch.bytes))
        let results: ResultNode[] = []
        if (remaining > 0) {
          if (announced.inlineNodes !== undefined && announced.inlineNodes.size > 0) {
            results = packResultsFromNodes(batch.facts, announced.inlineNodes, remaining, NOTICE_RESULT_COUNT)
          }
          if (results.length === 0) {
            results = packResults(this.#cas, batch.facts, remaining, { maxNodes: NOTICE_RESULT_COUNT })
          }
        }
        liveBatch = { domain: batch.domain, facts: batch.facts, ...(results.length > 0 ? { results } : {}) }
      }
      this.#emitSignal(logId, {
        seq: ring.seq, from: this.identity.id, to: null, topic: LOG_CHANGED_SIGNAL, payload, sentAtMs: this.#now(),
        ...(liveBatch !== undefined ? { publicBatch: liveBatch } : {}),
      })
    }
  }

  /** A log, loaded from the store on first use. */
  async #getLog(logId: string): Promise<HostLogState> {
    this.#touched.add(logId)
    const log = this.#logs.get(logId) ?? (await this.#load(logId))
    if (log === null || log.deleted) throw new Error(`LOG_NOT_FOUND:${logId}`)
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
    if (isSeatGroup(lb.group)) for (const old of await this.#lockboxesFor(log, lb.recipientHex)) if (isSeatGroup(old.group) && !seatNames(log.authority, old)) {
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
   * settlement policy names it (`notaryPolicy(voterKeyHex)`), and the key it signs guest join
   * attestations with (a log's default `trustedIssuers`).
   */
  info(): LogServiceInfo & { readonly voterKeyHex: string; readonly issuerPublicKeyHex: string } {
    return { nowMs: this.#now(), voterKeyHex: this.identity.publicKeyHex, issuerPublicKeyHex: this.identity.publicKeyHex }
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
    assertCreatorKey(genesis.creatorPublicKeyHex)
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
   */
  #inForce(registers: AuthorityRegisters, lb: GroupLockbox): boolean {
    return registers.groups.get(lb.group)?.commitments.get(lb.epoch) === lb.keyCommitment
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
    return { ok: true, signerHex }
  }

  /** Whether the host suspended the account `principalHex` acts for on this log. */
  #isSuspended(log: HostLogState, principalHex: PrincipalId): boolean {
    if (this.#suspendedAccount === null) return false
    const account = log.authority.accounts.get(principalHex)
    return account !== undefined && this.#suspendedAccount(log.genesis.logId, account)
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
        // A person's secrets go to their own devices, whatever they may do on the page (`seatBoxProblem`)
        if (!canDistribute && lb.recipientHex !== checked.signerHex && !isSeatGroup(lb.group) && !isCircle(lb.group)) {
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
   * delivers keys (`admit`, `deliver_keys`; for a circle, a member) checks before sealing, in one request for up to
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
        if (!(isCircle(group) ? inCircle(log.authority, group, checked.signerHex) : courier)) throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only a device that delivers keys')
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
  standing(logId: string, request: SignedHostRequest<{ readonly sinceMs?: number }>): Promise<LogStanding & { readonly nowMs: number; readonly removal: readonly StoredLogEntry[] }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'standing', null)
      if (!checked.ok) throw new Error(checked.reason)
      const standing = this.#standingOf(log, checked.signerHex)
      return { ...standing, nowMs: this.#now(), removal: standing.removed && !standing.reads ? await this.#removalOf(log, checked.signerHex, request.body.sinceMs ?? 0) : [] }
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
      .filter(e => e.authorTime >= sinceMs && e.authorTime <= removedAtMs).sort((a, b) => a.authorTime - b.authorTime).slice(0, PULL_PAGE_ENTRIES)
  }

  // --- Authority ---

  async submitAuthorityFact(
    logId: string,
    fact: SignedFact,
    options?: {
      /** Lockboxes of epochs the fact starts or lists; kept only if the fact settles, and it settles only if they are all kept. */
      readonly lockboxes?: readonly GroupLockbox[]
      /** Entry and statement cursors for an optional authority pull in the same round trip. */
      readonly catchUp?: { readonly entries: string; readonly votes: string } & LogReader
    },
  ): Promise<AuthorityFactResult> {
    const result = await this.#run(() => this.#submitAuthorityFact(logId, fact, options))
    const cursor = options?.catchUp
    if (!result.ok || typeof cursor?.entries !== 'string' || typeof cursor.votes !== 'string') return result
    // Pull through the ordinary reader after the write commits. The pull is an optional shortcut:
    // a failure reading the page cannot undo the write or hide its accepted receipt.
    const authorityPage = await this.pullAfter(logId, AUTHORITY_DOMAIN, cursor.entries, { votesAfter: cursor.votes, ...(cursor.reader !== undefined ? { reader: cursor.reader } : {}) }).catch(() => undefined)
    return authorityPage === undefined ? result : { ...result, authorityPage }
  }

  /** Keys this service has stored or read, by id: every relayed signal needs one. A hash names one key, whatever the log. */
  readonly #keysById = new Map<PrincipalId, KeyHex>()

  #rememberKey(id: PrincipalId, key: KeyHex): KeyHex {
    if (this.#keysById.size >= KEYS_REMEMBERED) this.#keysById.delete(this.#keysById.keys().next().value!)
    this.#keysById.set(id, key)
    return key
  }

  /** The key of `id`, or null: nobody showed it here. */
  async #keyOf(log: HostLogState, id: PrincipalId): Promise<KeyHex | null> {
    const known = this.#keysById.get(id)
    if (known !== undefined) return known
    // The creator's stands in the genesis, before they wrote anything
    if (principalOf(log.genesis.creatorPublicKeyHex) === id) return this.#rememberKey(id, log.genesis.creatorPublicKeyHex as KeyHex)
    const stored = await this.#get<WholeKey>(LogStoreKeys.key(log.genesis.logId, id))
    return stored === null ? null : this.#rememberKey(id, bytesToHex(stored[1]) as KeyHex)
  }

  /** Keep the key of an entry's author with the log: others name it by its id, and ask for it here (`keys`). */
  async #keepKey(logId: string, author: Uint8Array): Promise<void> {
    const id = idOf(author), row = LogStoreKeys.key(logId, id)
    if (this.#keptKeys.has(row)) return
    if (await this.#get(row) === null) { this.#put(row, [KEY_SCHEME, author] satisfies WholeKey); return }
    // Only what was read again is known to be stored: a write is undone with its call
    if (this.#keptKeys.size >= KEYS_REMEMBERED) this.#keptKeys.clear()
    this.#keptKeys.add(row)
  }
  readonly #keptKeys = new Set<string>()

  /**
   * The keys of `ids` that are here, for whoever may read who is on the log. The asker hashes each one against the id it asked
   * for (`LogKeys.takeAnswer`), so a wrong answer is as good as none.
   */
  async keys(logId: string, ids: readonly string[], options?: LogReader): Promise<readonly WholeKey[]> {
    return this.#run(async () => {
      if (!Array.isArray(ids) || ids.length > MAX_KEYS_ASKED || !ids.every(isPrincipalId)) throw new Error('KEYS_INVALID')
      const log = await this.#getLog(logId)
      await this.#checkDomainRead(log, AUTHORITY_DOMAIN, options?.reader)
      const found = await this.#getMany<WholeKey>(ids.map(id => LogStoreKeys.key(logId, id)))
      const out: WholeKey[] = []
      for (const [i, id] of ids.entries()) {
        // The creator's is in the genesis, and one that only sent signals so far is remembered and not stored
        const key = found[i] ?? this.#keysById.get(id) ?? (principalOf(log.genesis.creatorPublicKeyHex) === id ? log.genesis.creatorPublicKeyHex : null)
        if (key !== null) out.push(typeof key === 'string' ? [KEY_SCHEME, hexToBytes(key)] : key)
      }
      return out
    })
  }

  /** Store an entry at the next storage position, indexed by fact id and by author time. */
  async #storeEntry(logId: string, entry: StoredLogEntry, maxFutureSkewMs: number): Promise<StoredLogEntry> {
    const seq = await this.#nextSeq()
    const key = EntryKeys.entries(logId, entry.domain) + logTimeKey(seq)
    this.#put(key, entry)
    this.#put(LogStoreKeys.fact(logId, entry.domain, entry.factId), key)
    // A sealed vote goes by the digest of its copy, and other votes name it by its own id (`entriesNamed`)
    const own = entry.entry === undefined || entry.label === 'public' ? entry.factId : ownId(entry.entry)
    if (own !== entry.factId) this.#put(LogStoreKeys.fact(logId, entry.domain, own), key)
    const author = (entry.publicFact ?? entry.encryptedEnvelope)?.author
    if (author) await this.#keepKey(logId, author)
    const content = entryContent(entry)
    if (content.length > 0) await this.#nameContent(logId, contentNamer.entry(entry.factId), content)
    // A hidden author time is at most what this clock allows ahead: index it there, so a reader
    // starting after a checkpoint's cut still gets it
    const indexMs = shownAuthorTime(entry) ?? this.#now() + maxFutureSkewMs
    this.#put(EntryKeys.byTime(logId, entry.domain) + logTimeKey(indexMs) + '-' + entry.factId, key)
    this.#appended.add(logId)
    const announced = this.#announce(logId)
    const tag = noticeTag(logId, entry.domain, entry.factId)
    const genesis = this.#logs.get(logId)?.genesis
    const spec = genesis === undefined ? undefined : genesisRecordOf(genesis, entry.domain)
    if (spec !== undefined && domainLabel(spec) === 'public') {
      // Votes go by their tags alone: what they decide is no part of a write's group.
      // A bounded, complete group only. Never include authority, ciphertext,
      // private domains, or partial groups such as a command without its claim.
      if (entry.entry === undefined && announced.publicBatch !== null && (this.signalListener !== null || this.#watchers.size > 0)) {
        const batch = announced.publicBatch ??= { domain: entry.domain, facts: [], bytes: 0 }
        if (!entry.publicFact || entry.domain === AUTHORITY_DOMAIN || entry.domain !== batch.domain ||
          batch.facts.length >= NOTICE_MAX_ENTRIES ||
          (batch.bytes += utf8(encodeLogWire(entry.publicFact)).length) > 48 * 1024) announced.publicBatch = null
        else batch.facts.push(entry.publicFact)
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
    const {publicFact, encryptedEnvelope, entry: _entry, ...stub} = entry
    this.#put(key, prunedAt !== undefined ? {...stub, authorTime: prunedAt, pruned: true} : stub)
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
    for (const id of ids) {
      const key = await this.#get<string>(LogStoreKeys.fact(logId, domain, id))
      const entry = key === null ? null : await this.#get<StoredLogEntry>(key)
      if (key === null || entry === null) continue
      const namer = contentNamer.entry(id), body = entry.publicFact !== undefined || entry.encryptedEnvelope !== undefined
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
      const body = entry?.publicFact ?? entry?.encryptedEnvelope
      if (entry && body && body.target.kind !== 'family') this.#stripBody(key, entry, Number(row.key.slice(prefix.length).split('-')[0]))
      last = row.key
      if (++visited === 256) break
    }
    if (last) this.#put(cursor,last)
  }

  async #stored(logId: string, domain: string, factId: string): Promise<StoredLogEntry | null> {
    const key = await this.#get<string>(LogStoreKeys.fact(logId, domain, factId))
    return key === null ? null : this.#get<StoredLogEntry>(key)
  }

  /**
   * A log's authority facts as stored (any order). Each was verified once, when it was admitted
   * (`#submitAuthorityFact`, `restoreRecords`): folds take them on the store's word, bound to the
   * id they are stored under (a record whose fact does not hash to its id is left out).
   */
  async #authorityFacts(logId: string): Promise<SignedFact[]> {
    const facts = (await this.#scan(EntryKeys.entries(logId, AUTHORITY_DOMAIN))).flatMap(e => {
      const entry = decodeRecord<StoredLogEntry>(e.value)
      return entry.publicFact !== undefined && computeFactId(entry.publicFact) === entry.factId ? [entry.publicFact] : []
    })
    // Their hooks compile here, asynchronously, not in the folds that take them
    await prepareAuthorityHooks({ facts })
    return facts
  }

  /** The authored-order fold of a log's authority facts (`evaluateLogAuthority`), at `time` if given. */
  async #authorityAt(log: Pick<HostLogState, 'genesis'>, time?: number, more: readonly SignedFact[] = []) {
    if (more.length > 0) await prepareAuthorityHooks({ facts: more })
    return evaluateLogAuthority(log.genesis, [...await this.#authorityFacts(log.genesis.logId), ...more], time, true)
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

  /** `#allows` under the registers in force at an authored time (`#registersAt`). */
  #allowsIn(log: HostLogState, registers: AuthorityRegisters, principalHex: PrincipalId, cap: string, resource: string): boolean {
    const evaluation = registers === log.authority ? log.authorityEval : undefined
    return canOn(authorityStateOf(authorityGenesisOf(log.genesis), registers, evaluation), deviceSubjectOf(principalHex), cap, resourceTarget(log.genesis.logId, resource), this.#now())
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

  async #submitAuthorityFact(logId: string, fact: SignedFact, options?: { readonly lockboxes?: readonly GroupLockbox[] }): Promise<AuthorityFactResult> {
    const log = await this.#getLog(logId), result = await this.#judgeAuthorityFact(log, fact, options)
    const authorHex = idOf(fact.author)
    if (this.#allows(log, authorHex, 'read', logId)) return result
    if (result.ok) return { ...result, standing: this.#standingOf(log, authorHex) }
    // Why, in words, is for those who read the log
    return isOpen(log.genesis) ? result : { ...result, reason: result.code }
  }

  async #judgeAuthorityFact(log: HostLogState, fact: SignedFact, options?: { readonly lockboxes?: readonly GroupLockbox[] }): Promise<AuthorityFactResult> {
    const { logId } = log.genesis
    const factId = computeFactId(fact)
    if (await this.#stored(logId, AUTHORITY_DOMAIN, factId) !== null) {
      return { ok: false, code: 'DUPLICATE_FACT', reason: 'this authority fact is already held' }
    }
    // A binding declares its module, imports, config and initial state: folds read them from here
    const absent = await this.#absentContent(logId, declaredContent(fact))
    if (absent !== null) {
      return { ok: false, code: 'CONTENT_UNAVAILABLE', reason: `CONTENT_UNAVAILABLE: the fact declares content ${absent} the log does not hold; put it first (putContent)` }
    }
    const authorTime = fact.authorTime ?? 0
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
    // Who is not on the page writes to it here and now. A clock that is behind would date the fact into a window that is closed for the others.
    // The keys that say who signs may have been away for days: what they send counts from when the service saw it
    if (authorTime < this.#now() - skew && !isJoined(prior, idOf(fact.author)) && !fact.parts.every(p => p.kind === 'assertion' && p.relation.startsWith('signers_'))) {
      return { ok: false, code: 'FACT_STALE', nowMs: this.#now(), reason: 'FACT_STALE: a key that is not on the page yet dates its facts by the service clock' }
    }
    await prepareAuthorityHooks({ facts: [fact], registers: prior })
    const res = applyAuthorityFact(genesis, prior, evaluateAuthority(genesis, prior), fact, authorTime)
    if (!res.ok) return res
    // Chunk-aware host ingress coalescing for idempotent `import` / `track_activate` relays (§5.6).
    if (fact.parts.length === 1 && fact.parts[0]?.kind === 'assertion') {
      const decoded = partToAssertion(fact.parts[0])
      const authorHex = idOf(fact.author)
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
            entry: { domain: AUTHORITY_DOMAIN, label: 'public', factId, authorTime, publicFact: fact },
            factId,
          }
        }
      } else if (decoded?.relation === 'track_activate') {
        const tr = log.authority.tracks.get(decoded.trackId)
        if (tr !== undefined && !tr.soaking.has(decoded.key) && (tr.activeSeqs.get(decoded.key) ?? 0) >= decoded.seq) {
          return {
            ok: true,
            deduplicated: true,
            entry: { domain: AUTHORITY_DOMAIN, label: 'public', factId, authorTime, publicFact: fact },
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
    const registers = atTip ? res.registers : evaluateLogAuthority(log.genesis, [...(await this.#authorityFacts(logId)), fact], undefined, true).registers
    // An entry whose key epoch another one took stays valid where it is held already (`applyAuthorityFact`).
    // One that comes only now is asked for again, with a key for the epoch after
    for (const part of fact.parts) {
      const a = part.kind === 'assertion' ? partToAssertion(part) : null
      if (a?.relation === 'group_epoch' && registers.groups.get(a.group)?.commitments.get(a.epoch) !== a.keyCommitment) {
        return { ok: false, code: 'AUTHORITY_MALFORMED', reason: `group ${a.group} already has an epoch ${a.epoch}` }
      }
    }
    const checked = await this.#checkLockboxes(log, registers, options?.lockboxes ?? [], idOf(fact.author))
    if (!checked.ok) return { ok: false, code: 'LOCKBOX_REJECTED', reason: checked.reason }
    const entry = await this.#storeEntry(logId, { domain: AUTHORITY_DOMAIN, label: 'public', factId, authorTime, publicFact: fact }, skew)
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
    await this.#negentropy(logId,AUTHORITY_DOMAIN).insert({timestamp:entry.authorTime,id:entry.factId})
    for (const lb of checked.fresh) await this.#putLockbox(log, lb)
    await this.#forgetWithdrawn(log, before)
    this.#authorityChanges.push([logId, { before, after: log.authority, factId, authorTimeMs: authorTime }])
    return { ok: true, entry, factId }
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
    })
    return {
      issuerHex: this.identity.publicKeyHex, issuedAtMs: params.issuedAtMs, expiresAtMs, signatureHex,
      ...(groups.length > 0 ? { groups } : {}), ...(params.inviteId !== undefined ? { inviteId: params.inviteId } : {}),
    }
  }

  /**
   * RTT #2 for brand-new devices: the device's signed `join` fact, carrying an issuer attestation,
   * is checked by the authority fold at the authority clock (§1.1, §11.2). What the device then
   * holds comes from the page's grants (to its account, `@signed-in`, its org groups), never from the device.
   * The answer has what it opens the log with: `genesis`. While it does not read the log that is null, and `standing` says how it stands.
   */
  selfAdmit(
    logId: string,
    params: {
      readonly joinFact: SignedFact
      readonly lockboxes?: readonly GroupLockbox[]
    },
  ): Promise<
    | { readonly ok: true; readonly entry: StoredLogEntry; readonly lockboxes: readonly GroupLockbox[]; readonly genesis: DomainLogGenesis | null; readonly standing: LogStanding | null }
    | Extract<AuthorityFactResult, { readonly ok: false }>
  > {
    return this.#run(async () => {
      const deviceHex = idOf(params.joinFact.author)
      const res = await this.#submitAuthorityFact(logId, params.joinFact, params.lockboxes ? { lockboxes: params.lockboxes } : undefined)
      if (!res.ok) return res
      const log = await this.#getLog(logId)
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

      const bestCheckpoints: Record<string, LogCheckpoint | null> = {}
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
        bestCheckpoints[domain] = best
        deltaEntries[domain] = page.entries
        cursors[domain] = page.next
        if (known === undefined) { votes[domain] = voted.entries; voteCursors[domain] = voted.next }
        // Completeness belongs to a domain. A partial sibling must not force another
        // authority read, or another pull of a complete application history.
        if (known === undefined && best === null) {
          firstPages[domain] = { entries: page.entries.length, votes: voted.entries.length, more: page.more || voted.more }
        }
      }
      return {
        authenticated, principalHex, genesis: log.genesis,
        firstPages, bestCheckpoints, content, deltaEntries, cursors, votes, voteCursors, nowMs: this.#now(), groupEpochs, ...(prefetch ? { prefetch } : {}), ...(log.restored ? { restored: log.store } : {}),
        lockboxes,
      }
    })()
  }

  async #lockboxesFor(log: HostLogState, principalHex: PrincipalId): Promise<GroupLockbox[]> {
    return (await this.#scan(LogStoreKeys.recipientLockboxes(log.genesis.logId, principalHex))).map(e => decodeRecord<GroupLockbox>(e.value)).filter(lb => this.#inForce(log.authority, lb))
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
    } & SubmitItem,
  ): Promise<SubmitEntryResult> {
    return this.submitEntries(logId, { domain: params.domain, items: [params] }).then(r => r[0]!)
  }

  /** Store up to `SUBMIT_BATCH_ENTRIES` facts of one domain; a result per item. */
  submitEntries(
    logId: string,
    params: {
      readonly domain: string
      readonly items: readonly SubmitItem[]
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

  async #submitTogether(logId: string, { entries = [], content }: Pick<OpenLogParams, 'entries' | 'content'>): Promise<StoredLogEntry[]> {
    if (entries.length > SUBMIT_BATCH_ENTRIES) throw new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`)
    if (content !== undefined && content.logId !== logId) throw new Error('CONTENT_UNAUTHORIZED:REQUEST_LOG_MISMATCH')
    const plainNodes = content === undefined ? undefined : (await this.#ingestContent(content)).plainNodes
    const stored: StoredLogEntry[] = []
    for (const [index, { domain, lockboxes, ...item }] of entries.entries()) {
      const refuse = (refusal: JointRefusal['refusal']): never => { throw new JointRefusal(index, refusal) }
      let result: SubmitEntryResult | AuthorityFactResult
      if (domain === AUTHORITY_DOMAIN) {
        if (item.publicFact === undefined) return refuse({ ok: false, code: 'INVALID_SIGNATURE', reason: 'An authority entry is a public fact' })
        const held = await this.#stored(logId, domain, computeFactId(item.publicFact))
        result = held !== null ? { ok: true, entry: held } : await this.#submitAuthorityFact(logId, item.publicFact, lockboxes === undefined ? undefined : { lockboxes })
      } else {
        if (lockboxes !== undefined) return refuse({ ok: false, code: 'LOCKBOX_REJECTED', reason: 'Lockboxes go with the authority fact that starts or lists their epoch' })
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
    items: readonly SubmitItem[],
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
    for (const item of items) admitted.push(on === null ? await this.#admitEntry(log, logId, spec, { domain, ...item }, batch, evaluations) : await this.#admitVote(log, spec, on, item, batch, evaluations))
    const pending = [...batch.values()]
    if (pending.length === 0) return admitted as SubmitEntryResult[]
    if (inlineNodes !== undefined && inlineNodes.size > 0) {
      const announced = this.#announce(logId)
      const map = announced.inlineNodes ??= new Map<string, Uint8Array>()
      for (const [h, b] of inlineNodes) map.set(h, b)
    }
    const skew = this.#maxFutureSkewMs(log.genesis, on ?? domain)
    const entries: StoredLogEntry[] = []
    for (const { pendingIndex: _index, ...p } of pending) entries.push(await this.#storeEntry(logId, { domain, ...p }, skew))
    for (const entry of entries) {
      await this.#negentropy(logId, domain).insert({timestamp:entry.authorTime, id:entry.factId})
    }
    return admitted.map(a => 'pendingIndex' in a ? { ok: true, entry: entries[a.pendingIndex]! } : a)
  }

  /**
   * Check one entry of the votes on `on`: whoever a policy of that domain ever let vote may write there. Which votes
   * count for which times, and what they come to, is for the replicas.
   */
  async #admitVote(log: HostLogState, spec: DomainRecord | undefined, on: string, { entry: bytes, key }: SubmitItem, batch: Map<string, PendingEntry>, evaluations: Map<number, AuthorityRegisters>): Promise<SubmitEntryResult | PendingEntry> {
    const refuse = (code: 'INVALID_SIGNATURE' | 'UNAUTHORIZED' | 'PRINCIPAL_SUSPENDED' | 'BEFORE_GENESIS', reason: string) => ({ ok: false, code, reason }) as const
    // Of a private log, nobody hears more who has not shown that they may vote or are on it
    const telling = isOpen(log.genesis)
    if (spec === undefined) return telling ? { ok: false, code: 'UNKNOWN_DOMAIN', reason: `Domain ${votesDomain(on)} not found` } : STRANGER
    if (!(bytes instanceof Uint8Array) || !(key instanceof Uint8Array)) return refuse('INVALID_SIGNATURE', `${spec.domain} holds entries, each given with its author's key`)
    let read: ReturnType<typeof entryRow>
    try { read = entryRow(log.genesis.logId, spec, bytes) } catch (err) { throwHostFault(err); return telling ? refuse('INVALID_SIGNATURE', errorMessage(err)) : STRANGER }
    const { row, outer } = read, { logId, createdAtMs } = log.genesis, by = idOf(key)
    const held = batch.get(row.factId) ?? await this.#stored(logId, spec.domain, row.factId)
    if (held !== null) return 'pendingIndex' in held ? held : { ok: true, entry: held }
    if (!entryHolds(outer, key)) return !telling ? STRANGER : refuse('INVALID_SIGNATURE', 'The entry\'s signature does not hold for this key')
    if (this.#isSuspended(log, by)) return refuse('PRINCIPAL_SUSPENDED', `Principal ${by.slice(0, 12)} is suspended on this service`)
    if (!await this.#mayVote(log, on, by)) return this.#isStranger(log, by) ? STRANGER : refuse('UNAUTHORIZED', `Principal ${by.slice(0, 12)} signs nothing for ${on}`)
    if (row.authorTime < createdAtMs) return refuse('BEFORE_GENESIS', `BEFORE_GENESIS: dated ${row.authorTime}, before the log was created at ${createdAtMs}`)
    const skew = this.#maxFutureSkewMs(log.genesis, on)
    if (row.authorTime > this.#now() + skew) return { ok: false, code: 'FACT_FROM_FUTURE', retryAtMs: row.authorTime - skew, reason: `FACT_FROM_FUTURE: dated more than ${skew} ms ahead; retry at ${row.authorTime - skew}` }
    if ('sealing' in outer.entry) {
      const { epoch } = outer.entry.sealing, epochs = log.authority.groups.get(row.label)
      if (epochs?.commitments.has(epoch) !== true) return refuse('UNAUTHORIZED', `Group ${row.label} has no epoch ${epoch} on the log`)
      if (epoch < epochs.minWriteEpoch) return { ok: false, code: 'EPOCH_ROTATION_REQUIRED', group: row.label, minWriteEpoch: epochs.minWriteEpoch, receivedEpoch: epoch }
      if (await this.#epochOver(log, row.label, epoch, row.authorTime, evaluations)) return { ok: false, code: 'EPOCH_EXPIRED', group: row.label, epoch, reason: `EPOCH_EXPIRED: a reader of ${row.label}@${epoch} lost read before ${row.authorTime}; start the next epoch and seal it again` }
    }
    // An entry names its author by the id alone: whoever pulls it asks for the key
    await this.#keepKey(logId, key)
    const { domain: _domain, ...pending } = row, admitted = { pendingIndex: batch.size, ...pending }
    batch.set(row.factId, admitted)
    // A vote of its own that it doesn't have: its store isn't the one it voted from
    if (by === this.identity.id && !log.restored) { log.restored = true; this.#saveMeta(log) }
    return admitted
  }

  /** Whether this key signs the log's roots, or a policy of `domain` names it, or a role that it held at some state of the authority. */
  async #mayVote(log: HostLogState, domain: string, by: PrincipalId): Promise<boolean> {
    if ((log.authority.domainFinality.get(domain) ?? []).some(({ verifier: { policy } }) => isSequencePolicy(policy) && sequenceMembers(policy).some(m => principalOf(m.key) === by))) return true
    if (Object.hasOwn(log.authority.signerLists.get('roots')?.signers ?? {}, by)) return true
    for (const policy of this.#policiesOf(log, domain)) if (await this.#maySign(log, policy, by)) return true
    return false
  }

  /** Whether a reader of `label`'s epoch had lost read by `atMs`: what is sealed for it then would still reach them. */
  async #epochOver(log: HostLogState, label: string, epoch: number, atMs: number, evaluations: Map<number, AuthorityRegisters>): Promise<boolean> {
    const registers = await this.#registersAt(log, atMs, evaluations)
    return epochReaderExpired(() => authorityStateOf(authorityGenesisOf(log.genesis), registers, registers === log.authority ? log.authorityEval : undefined), registers, label, epoch, atMs)
  }

  /**
   * A fact's guest standing (`guestStanding`) under `registers`, the authority through its author
   * time, as every replica judges it: every command part's topic open to guests, and nothing else in
   * it (no upgrade, no authority assertion but its credential). The latest authority only narrows
   * it: a ban or a closed topic since refuses it, as it would any guest write dated back. An
   * admission since does not: its author is a member there, so no guest, yet its write, on its way
   * when the admission folded, was a guest's at its time (specs/tla/GuestQuota.tla `NoLostWrite`).
   */
  async #guestOf(log: HostLogState, registers: AuthorityRegisters, domain: string, fact: SignedFact): Promise<{ readonly account: string | null; readonly joins?: unknown } | undefined> {
    if (!opensWrites(registers)) return undefined
    const genesis = authorityGenesisOf(log.genesis)
    const authorHex = idOf(fact.author)
    const account = credentialOf(fact)?.accountId
    const admittedSince = !isJoined(registers, authorHex) && isJoined(log.authority, authorHex) &&
      !isBannedSigner(log.authority, authorHex) && (account === undefined || !log.authority.banned.has(accountSubject(account)))
    let standing: { readonly account: string | null; readonly joins?: unknown } | undefined
    const claimIntentIds: (string | null)[] = []
    for (const part of fact.parts) {
      if (part.kind === 'assertion') {
        const isExecutionClaim = isExecutionClaimPart(part)
        if (isExecutionClaim) {
          claimIntentIds.push(typeof part.tuple[5] === 'string' && /^[0-9a-f]{64}$/u.test(part.tuple[5]) ? part.tuple[5] : null)
        }
        if (part.relation !== 'credential' && part.relation !== 'guest_name' && part.relation !== 'preview' && !isExecutionClaim) return undefined
        continue
      }
      if (part.kind !== 'command') return undefined
      const next = guestStanding(genesis, registers, fact, part.topic, this.#now())
      if (next === undefined) return undefined
      if (!admittedSince && guestStanding(genesis, log.authority, fact, part.topic, this.#now()) === undefined) return undefined
      // One fact is a joining member's write or a guest's, never both
      if (standing !== undefined && (standing.joins === undefined) !== (next.joins === undefined)) return undefined
      standing = next
    }
    if (claimIntentIds.length > 0 && !claimsDecided(log, fact)) {
      return undefined
    }
    if (standing === undefined && claimIntentIds.length > 0 && claimIntentIds.every((id): id is string => id !== null)) {
      // Deferred execution-claim-only fact from a guest writer (`attest: 'deferred'`):
      // ONLY accepted when EVERY claim names a settled command fact authored by THIS SAME guest!
      const senderHex = idOf(fact.author)
      for (const intentId of claimIntentIds) {
        const prior = await this.#stored(log.genesis.logId, domain, intentId)
        if (prior?.publicFact === undefined || idOf(prior.publicFact.author) !== senderHex) return undefined
      }
      const c = credentialOf(fact)
      standing = guestContentStanding(genesis, log.authority, senderHex, c, this.#now())
    }
    return standing
  }

  /**
   * Check a guest's fact against the log's guest limits as every replica counts them
   * (log-guest-quota.ts): with the guest facts held in the window of its author time, in authored
   * order. Refused for good (`quota`) when it would be excluded, or when the window already holds
   * twice a limit's facts of its key, account or of all guests (an author dating facts ever earlier
   * would otherwise have each stored while pushing a later one out). Kept with the log, so a
   * restarted service counts the same. Taken: it joins the window's index.
   */
  async #checkGuestQuota(log: HostLogState, domain: string, fact: SignedFact, factId: string): Promise<SubmitEntryResult | null> {
    const logId = log.genesis.logId
    const t = fact.authorTime ?? 0
    const item = await this.#guestQuotaItemAt(log, factId, fact)
    // A guest's deferred claims-only fact (`attest: 'deferred'`) is not counted: each of its claims
    // names a command of the same guest, which was (`#guestOf`), so the commands bound them
    if (item === null && !fact.parts.some(p => p.kind === 'command')) return null
    if (item === null) return { ok: false, code: 'UNAUTHORIZED', reason: 'no guest standing at the fact\'s author time' }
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

  /** `fact` as the guest limits count it, under the authority through its author time (as replicas fold it). */
  async #guestQuotaItemAt(log: HostLogState, factId: string, fact: SignedFact): Promise<GuestQuotaItem | null> {
    const t = fact.authorTime ?? 0
    // As replicas judge it, from the grants at the fact's time (`guestStanding`)
    return guestQuotaItem(factId, fact, authorityGenesisOf(log.genesis), await this.#registersBefore(log, t))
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

  /** Whether a private log has never heard of `senderHex`, nor lets such keys write: it is told nothing else, whatever it sent. */
  #isStranger(log: HostLogState, senderHex: PrincipalId): boolean {
    return !isOpen(log.genesis) && !log.authority.devices.has(senderHex) && !opensWrites(log.authority)
  }

  /** Check one fact for a batch: a refusal, an entry already sequenced, or one to sequence now. */
  async #admitEntry(
    log: HostLogState,
    logId: string,
    spec: DomainRecord | undefined,
    params: {
      readonly domain: string
      readonly publicFact?: SignedFact
      readonly encryptedEnvelope?: EncryptedFactEnvelope
    },
    batch: Map<string, PendingEntry>,
    evaluations: Map<number, AuthorityRegisters>,
  ): Promise<SubmitEntryResult | PendingEntry> {
    // Said once it is known who asks
    const unknownDomain = { ok: false, code: 'UNKNOWN_DOMAIN', reason: `Domain ${params.domain} not found` } as const
    let factId: string
    let authorTime: number
    let senderHex: PrincipalId | 'anonymous'
    let label: FactLabel
    let hiddenPseudonym: string | null = null

    if (params.publicFact !== undefined) {
      if (!verifySignedFact(params.publicFact)) {
        return { ok: false, code: 'INVALID_SIGNATURE', reason: 'SignedFact ML-DSA-65 verification failed' }
      }
      senderHex = idOf(params.publicFact.author)
      if (this.#isStranger(log, senderHex)) return STRANGER
      if (spec === undefined) return unknownDomain
      const refusal = familyAdmission(params.publicFact, log.genesis)
      if (refusal !== null) return { ok: false, code: refusal.code, reason: refusal.reason }
      label = params.publicFact.label
      factId = computeFactId(params.publicFact)
      authorTime = params.publicFact.authorTime ?? 0
    } else if (params.encryptedEnvelope !== undefined) {
      const env = params.encryptedEnvelope
      const epochs = log.authority.groups.get(env.label)
      // The sender is whoever signed the outer payload: a named author, or one of the epoch's listed
      // pseudonyms (a member who chose to hide). Claimed authors are never trusted.
      const listed = epochs?.pseudonyms.get(env.epoch)
      const outer = verifyEnvelopeOuter(env, key => listed?.has(pseudonymHash(key)) === true)
      if (!outer.ok) {
        return isOpen(log.genesis) ? { ok: false, code: 'INVALID_SIGNATURE', reason: outer.reason } : STRANGER
      }
      if (outer.author !== null && this.#isStranger(log, idOf(outer.author))) return STRANGER
      if (spec === undefined) return unknownDomain
      if (!targetMatchesLog(env.target, log.genesis)) {
        return { ok: false, code: 'UNAUTHORIZED', reason: 'EncryptedFactEnvelope target does not match this log' }
      }
      label = env.label
      if (epochs === undefined || !epochs.commitments.has(env.epoch)) {
        return { ok: false, code: 'UNAUTHORIZED', reason: `Group ${env.label} has no epoch ${env.epoch} on the log` }
      }
      const minWriteEpoch = epochs.minWriteEpoch
      // Min-write-epoch ingress gating: reject writes encrypted under exposed pre-rotation epochs!
      if (env.epoch < minWriteEpoch) {
        // Unless it is the very envelope this log stored before the rotation (its id is the hash of
        // these bytes): a retry whose first answer was lost settles, and is not sealed and stored again
        const held = await this.#stored(logId, params.domain, bytesToHex(sha256Sync(encodeKernelCbor(env))))
        if (held !== null) return { ok: true, entry: held }
        return {
          ok: false,
          code: 'EPOCH_ROTATION_REQUIRED',
          group: env.label,
          minWriteEpoch,
          receivedEpoch: env.epoch,
        }
      }
      if (outer.author === null) hiddenPseudonym = pseudonymHash(env.mailboxKey!)
      if (env.content !== undefined) {
        try { validateDeclaredContent(env.content) } catch {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'ENVELOPE_CONTENT_INVALID: content ids are 1 to MAX_FACT_CONTENT ascending 64-hex digests' }
        }
      }
      factId = bytesToHex(sha256Sync(encodeKernelCbor(env)))
      authorTime = env.authorTime ?? 0
      senderHex = outer.author !== null ? idOf(outer.author) : 'anonymous'
    } else {
      return { ok: false, code: 'INVALID_SIGNATURE', reason: 'Must provide publicFact or encryptedEnvelope' }
    }
    if (label !== domainLabel(spec)) {
      return { ok: false, code: 'UNAUTHORIZED', reason: `Domain ${params.domain} holds label ${domainLabel(spec)}, not ${label}` }
    }

    // A withdrawn fact is never sequenced again
    if (log.authority.withdrawn.has(domainFactKey(params.domain, factId))) {
      return { ok: false, code: 'UNAUTHORIZED', reason: 'FACT_WITHDRAWN: a moderator withdrew this fact' }
    }

    // A retry of a fact this log holds is answered with the entry it holds, before anything that can
    // change since it was stored (the clock, the author's standing, an epoch's readers, the rate
    // window): an attempt whose answer was lost then settles on the retry, and the author never
    // takes a fact the log holds for refused (and drops it, past the cursor that brought it)
    const inBatch = batch.get(factId)
    if (inBatch !== undefined) return inBatch
    const entry = await this.#stored(logId, params.domain, factId)
    if (entry !== null) return { ok: true, entry }

    // A fact dated further ahead than the domain's policy allows is held by replicas until due: the
    // author retries then. A hidden author time cannot be checked here; replicas hold it all the same.
    const shown = shownAuthorTime(params)
    // Dated before the log existed: every replica refuses it (`before_genesis`). A hidden time is
    // refused by the replicas that open it
    if (shown !== null && shown < log.genesis.createdAtMs) {
      return { ok: false, code: 'BEFORE_GENESIS', reason: `BEFORE_GENESIS: authored at ${shown}, before the log was created at ${log.genesis.createdAtMs}` }
    }
    const skew = this.#maxFutureSkewMs(log.genesis, params.domain)
    if (shown !== null && shown > this.#now() + skew) {
      return { ok: false, code: 'FACT_FROM_FUTURE', retryAtMs: shown - skew, reason: `FACT_FROM_FUTURE: dated more than ${skew} ms ahead; retry at ${shown - skew}` }
    }
    // Sealed under an epoch a reader's `until` passed before the author time (a hidden time: before
    // now), it would reach that reader: the writer keeps it queued and rewraps it once it has started
    // the group's next epoch (`epochReaderExpired`)
    if (params.encryptedEnvelope !== undefined) {
      const env = params.encryptedEnvelope
      const judgedAt = shown ?? this.#now()
      if (await this.#epochOver(log, env.label, env.epoch, judgedAt, evaluations)) {
        return { ok: false, code: 'EPOCH_EXPIRED', group: env.label, epoch: env.epoch, reason: `EPOCH_EXPIRED: a reader of ${env.label}@${env.epoch} lost read before ${judgedAt}; start the next epoch and rewrap` }
      }
    }

    // Named senders need write at the fact's author time (the authored-order authority fold before
    // it); a hidden sender proved key-holding with the epoch mailbox tag. A key that has not joined
    // is judged by the grants, as replicas judge it from the fact itself (`guestStanding`): on a page
    // open to it its write joins the page (a member's write under its role, no guest budget); where
    // only a topic is open it writes as a guest, counted against the log's guest limits. Either way
    // its execution claims need `decide`.
    let guest: { readonly account: string | null } | undefined
    if (senderHex !== 'anonymous') {
      if (this.#isSuspended(log, senderHex)) return { ok: false, code: 'PRINCIPAL_SUSPENDED', reason: `Principal ${senderHex.slice(0, 12)} is suspended on this service` }
      const registers = await this.#registersAt(log, shown ?? Number.MAX_SAFE_INTEGER, evaluations)
      if (!isJoined(registers, senderHex) || !this.#allowsIn(log, registers, senderHex, 'write', logId)) {
        const standing = params.publicFact !== undefined ? await this.#guestOf(log, registers, params.domain, params.publicFact) : undefined
        if (standing === undefined) return { ok: false, code: 'UNAUTHORIZED', reason: `Principal ${senderHex.slice(0, 12)} lacks write capability` }
        if (standing.joins === undefined) guest = standing
      }
    }
    // An import: its importer wrote as a member (above). The command's author is judged as if it
    // wrote here at the import's time: a member's write, or a guest's counted against the limits
    const imported = params.publicFact === undefined ? null : importedFactOf(params.publicFact)
    if (imported !== null) {
      const authorHex = idOf(imported.author)
      if (this.#isSuspended(log, authorHex)) return { ok: false, code: 'PRINCIPAL_SUSPENDED', reason: `Principal ${authorHex.slice(0, 12)} is suspended on this service` }
      const registers = await this.#registersAt(log, shown ?? Number.MAX_SAFE_INTEGER, evaluations)
      if (!isJoined(registers, authorHex) || !this.#allowsIn(log, registers, authorHex, 'write', logId)) {
        const authorStanding = await this.#guestOf(log, registers, params.domain, { ...imported, target: params.publicFact!.target })
        if (authorStanding === undefined) return { ok: false, code: 'UNAUTHORIZED', reason: `Principal ${authorHex.slice(0, 12)} lacks write capability` }
        if (authorStanding.joins === undefined) guest = authorStanding
      }
    }

    // A fold may read the content a fact declares, and every reader fetches it from here: so a fact
    // declaring content the log does not hold in full is refused, never settled (`declaredContent`;
    // a sealed fact's declarations ride in clear on its envelope)
    {
      const declared = params.publicFact !== undefined ? declaredContent(params.publicFact) : (params.encryptedEnvelope?.content ?? [])
      const absent = await this.#absentContent(logId, declared)
      if (absent !== null) {
        return { ok: false, code: 'CONTENT_UNAVAILABLE', reason: `CONTENT_UNAVAILABLE: the fact declares content ${absent} the log does not hold; put it first (putContent)` }
      }
    }

    const nowMs = this.#now()

    if (guest !== undefined) {
      const refused = await this.#checkGuestQuota(log, params.domain, params.publicFact!, factId)
      if (refused !== null) return refused
    }

    // At most so many writes in each window. A hidden sender is counted by its epoch pseudonym, under
    // the same limit, without the service learning who it is
    if (log.genesis.ingressRateLimit !== undefined) {
      const windowMs = log.genesis.ingressRateLimit.windowMs ?? DEFAULT_INGRESS_WINDOW_MS
      const bucket = Math.floor(nowMs / windowMs)
      // Only the current window counts; earlier events are dropped, so the record stays bounded
      log.ingressEvents = log.ingressEvents.filter(e => Math.floor(e.time / windowMs) === bucket)
      const rated = hiddenPseudonym !== null ? `pseudonym:${hiddenPseudonym}` : senderHex
      if (log.ingressEvents.filter(e => e.principal === rated).length >= log.genesis.ingressRateLimit.maxPerWindow) {
        this.#put(LogStoreKeys.ingress(logId), log.ingressEvents)
        return {
          ok: false,
          code: 'INGRESS_RATE_LIMITED',
          principalHex: rated,
          bucket: BigInt(bucket),
        }
      }
      log.ingressEvents.push({ principal: rated, eventId: factId, time: nowMs })
      this.#put(LogStoreKeys.ingress(logId), log.ingressEvents)
    }

    const pendingEntry: PendingEntry = {
      pendingIndex: batch.size,
      factId,
      label,
      authorTime,
      ...(params.publicFact !== undefined ? { publicFact: params.publicFact } : {}),
      ...(params.encryptedEnvelope !== undefined ? { encryptedEnvelope: params.encryptedEnvelope } : {}),
    }
    // A signed-in guest's accepted fact lets it use signals for its sign-in's window
    if (guest?.account != null) {
      const signedIn = signedInGuestOf(params.publicFact!)
      if (signedIn !== null) {
        const key = EntryKeys.signedInGuest(logId, senderHex as PrincipalId)
        const held = await this.#get<SignedInGuest>(key)
        const next = laterSignedInGuest(held, signedIn)
        if (next !== held) this.#put(key, next)
      }
    }
    batch.set(factId, pendingEntry)
    return pendingEntry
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
      const signers = signersOf(logId, log.authority), list = signers.lists.get('roots')!, by = idOf(request.signer)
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
      const { signedBy: { weight, keys }, picture: made } = checkRoot({ ...signers, lists: new Map([['roots', { ...list, need: 1 }]]) }, domain, votes)
      if (picture !== undefined) {
        const root = contentRootOf(picture)
        if (made === null || root !== bytesToHex(made)) throw new Error('CHECKPOINT_PICTURE_INVALID')
        if (((await this.#get<ContentMark>(LogStoreKeys.content(logId, root)))?.[0] ?? 0) === ContentState.NONE) throw new Error('CHECKPOINT_PICTURE_UNKNOWN: put the picture as content first')
      }
      let cp: LogCheckpoint = { domain, throughMs, before, votes, ...(bundle ? { bundle } : {}), ...(picture ? { picture } : {}) }
      const offers = EntryKeys.offeredCheckpoints(logId, domain), offered = { ...await this.#get<Readonly<Record<string, LogCheckpoint>>>(offers) }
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
        const { picture: _, ...rest } = cp, agreed = checkRoot(signers, domain, [...all.values()]).picture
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
    return { entries: page.entries, votes: votes.entries, more: page.more || votes.more, next: page.next, nextVotes: votes.next, ...(log.restored ? { restored: log.store } : {}) }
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

  /** Whether this service has something to sign for the log: any of its domains, or the days of a change of who signs. Nothing in a restored one (`StoredLogMeta.restored`). */
  #signsFor(log: HostLogState): boolean {
    if (log.restored) return false
    return (log.authority.signersAsks.size > 0 && log.authority.signers.by === principalOf(this.identity.publicKeyHex)) || [AUTHORITY_DOMAIN, ...log.genesis.domains.map(d => d.domain)].some(d => this.#dutyPolicy(log, d) !== null)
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
    })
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
        const domains = log.restored ? [] : this.#votedDomains(log)
        // How far back a write can still wait to be closed past
        const longestMs = Math.max(0, ...domains.map(d => Math.max(d.windowMs, d.signs?.slackMs ?? 0)))
        for (const { domain, signs } of domains) {
          if (signs === null) owes(await this.#watchDomain(log, domain, longestMs))
          else owes(await this.#voteOn(log, domain, signs, longestMs, given))
        }
        // Every domain it votes on is closed past the writes of all: an application domain's cut is
        // bounded by the authority domain's, which may be quiet
        owes(await this.#closeDomains(log, domains, longestMs, given))
        if (!log.restored) owes(await this.#countDays(log))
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
  async #watchDomain(log: HostLogState, domain: string, longestMs: number): Promise<number | null> {
    const now = this.#now(), key = EntryKeys.duty(log.genesis.logId, domain), prefix = EntryKeys.entries(log.genesis.logId, domain)
    const duty = (await this.#get<VoteDuty>(key)) ?? NO_DUTY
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
      reach([entry.factId, shownAuthorTime(entry)])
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
  async #closeDomains(log: HostLogState, domains: readonly VotedDomain[], longestMs: number, given: ServiceVote[]): Promise<number | null> {
    const logId = log.genesis.logId
    const now = this.#now()
    const held: (VotedDomain & { readonly duty: VoteDuty; readonly marks: readonly number[] })[] = []
    for (const d of domains) {
      const duty = (await this.#get<VoteDuty>(EntryKeys.duty(logId, d.domain))) ?? NO_DUTY
      held.push({ ...d, duty, marks: duty.marks ?? [] })
    }
    let nextAt: number | null = null, authority: number | null = null
    const closings: number[] = [], next = new Map<string, VoteDuty>()
    for (const { domain, signs, duty } of held) {
      if (signs === null) continue
      const { slackMs, intervalMs } = signs
      let { closed } = duty, closeThrough = Number.NEGATIVE_INFINITY, closeAt = Infinity
      for (const other of held) for (const t of domain === AUTHORITY_DOMAIN && other.duty.lateMs !== undefined ? [...other.marks, other.duty.lateMs] : other.marks) {
        const at = t + Math.max(slackMs, other.windowMs)
        if (at <= now) closeThrough = Math.max(closeThrough, t)
        else closeAt = Math.min(closeAt, at)
      }
      if (closed < closeThrough) {
        // Too soon after its last vote: the next one, which lists what is new, closes too
        if (duty.lastAtMs !== null && now < duty.lastAtMs + intervalMs) closeAt = now
        else {
          const said = await this.#say(log, domain, signs, duty, [], true, given)
          next.set(domain, said)
          closed = said.closed
        }
      }
      const { lastAtMs } = next.get(domain) ?? duty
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
   * since anybody can date a fact back. Returns when the next is due.
   */
  async #countDays(log: HostLogState): Promise<number | null> {
    const logId = log.genesis.logId, key = EntryKeys.counted(logId), { signers, signersAsks } = log.authority, now = this.#now()
    const had = (await this.#get<CountedDays>(key)) ?? { seen: {}, signed: null }
    if (signers.by !== principalOf(this.identity.publicKeyHex) || (signersAsks.size === 0 && Object.keys(had.seen).length === 0)) return null
    const seen: CountedDays['seen'] = Object.fromEntries([...signersAsks].flatMap(([id, { since, after }]) => (since === null || after !== signers.step.number ? [] : [[id, had.seen[id]?.since === since ? had.seen[id] : { since, at: Math.max(now, since) }]])))
    const due = Object.entries(seen).filter(([, s]) => s.refused !== true).map(([id, { at }]) => ({ id, from: at, to: at + signers.waitMs })).sort((a, b) => a.to - b.to || (a.id < b.id ? -1 : 1))
    const { number, hash } = signers.step, first = had.signed === hash ? undefined : due[0]
    this.#put(key, { seen, signed: had.signed } satisfies CountedDays)
    if (first === undefined) return null
    if (first.to > now) return first.to
    const fact = createAuthorityFact({ logId, author: this.identity, authorTimeMs: Math.max(now, log.authority.timeMs), assertions: [{ relation: 'signers_say', ask: first.id, word: { from: first.from, to: first.to }, step: { number, hash } }] })
    const taken = await this.#submitAuthorityFact(logId, fact)
    this.#put(key, (taken.ok ? { seen, signed: hash } : { seen: { ...seen, [first.id]: { ...seen[first.id]!, refused: true } }, signed: had.signed }) satisfies CountedDays)
    // After a step nothing waits, after a refusal perhaps something else does
    return now
  }

  /** Give the votes this service owes on one domain now; when it next owes something (null: nothing pending). */
  async #voteOn(log: HostLogState, domain: string, policy: ResolvedSettlement, longestMs: number, given: ServiceVote[]): Promise<number | null> {
    const logId = log.genesis.logId
    const now = this.#now()
    const dutyKey = EntryKeys.duty(logId, domain)
    const duty = (await this.#get<VoteDuty>(dutyKey)) ?? NO_DUTY
    const nextFree = duty.lastAtMs === null ? now : duty.lastAtMs + policy.intervalMs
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
      ;(shown !== null && shown > now ? deferred : reached).push([entry.factId, shown])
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
    const said = await this.#say(log, domain, policy, duty, reached, !pendingNew, given)
    const marks = markWrites(duty.marks ?? [], reached.map(c => c[1] ?? now), longestMs, now)
    const lateMs = domain !== AUTHORITY_DOMAIN && reached.some(c => c[1] !== null && c[1] <= said.closed) ? said.closed : duty.lateMs
    // Closed once behind the last entry, and behind the latest date that a hidden one can have
    const closeAts = [...(duty.closeAtMs === null ? [] : [duty.closeAtMs]), ...reached.map(c => (c[1] ?? now) + policy.slackMs)].filter(at => at - policy.slackMs > said.closed)
    const lastHidden = said.hidden.reduce((at, [, until]) => Math.max(at, until + policy.slackMs), 0)
    const closeAtMs = closeAts.length > 0 ? closeAts.reduce((a, b) => Math.max(a, b)) : lastHidden > 0 ? lastHidden : null
    this.#put(dutyKey, { ...said, cursor, deferred, closeAtMs, marks, ...(lateMs !== undefined ? { lateMs } : {}) } satisfies VoteDuty)
    return nextDue(said.lastAtMs! + policy.intervalMs, pendingNew, closeAtMs, deferred)
  }

  /**
   * List these on `domain`, and with `closes` close it up to `slackMs` ago: one vote, or as many as the list takes.
   * They are stored with the duty after them, which the caller keeps, so no two ever follow the same one. A vote says
   * nothing about what is dated later than itself, so an entry that hides its date is listed again until it can't be.
   */
  async #say(log: HostLogState, domain: string, { slackMs }: ResolvedSettlement, duty: VoteDuty, reached: readonly Listed[], closes: boolean, given: ServiceVote[]): Promise<VoteDuty> {
    const { genesis: { logId }, authority: { signers: { step: under } } } = log, now = this.#now(), skew = this.#maxFutureSkewMs(log.genesis, domain)
    const hidden = new Map([...duty.hidden, ...reached.flatMap(([copy, at]) => at === null ? [[copy, now + skew] as const] : [])])
    // What it has closed it can't list any more
    const list = new Map<string, number | null>([...[...hidden.keys()].map(copy => [copy, null] as const), ...reached.filter(([, at]) => at !== null && at > duty.closed)])
    const all = [...list], record = votesRecord(genesisRecordOf(log.genesis, domain)!)
    let { after, lastAtMs, closed } = duty
    for (let from = 0; from === 0 || from < all.length; from += LISTED_AT_ONCE) {
      const at = Math.max(now, (lastAtMs ?? -1) + 1), last = from + LISTED_AT_ONCE >= all.length
      if (last && closes) closed = Math.max(closed, at - slackMs)
      const parts: EntryPart[] = [['after', after === null ? null : hexToBytes(after)], ...voteParts({
        under, list: all.slice(from, from + LISTED_AT_ONCE).map(([copy, t]) => ({ copy: hexToBytes(copy), at: t })), closed: last && closes && closed >= 0 ? closed : null,
      })]
      const head: EntryHead = { log: hexToBytes(logId), domain: record.domain, by: hexToBytes(this.identity.id), at }
      const vote = await signVote(this.identity, head, parts), id = bytesToHex(vote.id)
      await this.#storeEntry(logId, { domain: record.domain, label: domainLabel(record), factId: bytesToHex(vote.copy), authorTime: at, entry: vote.entry }, skew)
      await this.#negentropy(logId, record.domain).insert({ timestamp: at, id: bytesToHex(vote.copy) })
      given.push({ domain, id, atMs: at })
      after = id
      lastAtMs = at
    }
    return { ...duty, after, lastAtMs, closed, hidden: [...hidden].filter(([, until]) => until > now) }
  }

  /**
   * Content-Intrinsic Negentropy reconciliation (§11.1):
   * Keyed STRICTLY by `(authorTime, factId)` (or `(0, factId)` when hidden under Hardened Metadata) —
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
   * The entries of `domain` that go by these names, each a copy's or an entry's own id: at most `PULL_PAGE_ENTRIES` names, and
   * no more bytes than a page has, but always one. Those left out are missing here or have to be asked for again. For whoever
   * may pull the domain, a domain of votes included. Whoever asks checks each by its digest, so nobody's word counts.
   */
  entriesNamed(
    logId: string,
    domain: string,
    names: readonly string[],
    options?: LogReader,
  ): Promise<readonly StoredLogEntry[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      await this.#checkDomainRead(log, domain, options?.reader)
      if (!Array.isArray(names) || names.length > PULL_PAGE_ENTRIES) throw new Error(`ENTRY_NAMES_INVALID: at most ${PULL_PAGE_ENTRIES} names`)
      const out = new Map<string, StoredLogEntry>()
      let size = 0
      for (let i = 0; i < names.length; i += 64) for (const entry of await Promise.all(names.slice(i, i + 64).map((name: string) => this.#stored(logId, domain, name)))) {
        if (entry === null || out.has(entry.factId)) continue
        size += encodeRecord(entry).length
        if (out.size > 0 && size > LOG_BATCH_BYTES) return [...out.values()]
        out.set(entry.factId, entry)
      }
      return [...out.values()]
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
        const obs = await verifyReleaseObservation(this.#cas, signed.auth.certificateRef, {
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
   * Verify every presented entry (`validLogEntry`) and vote before staging it at a fresh storage position;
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
      const { entries, votes } = this.#checkedPage(staged.genesis, page)
      await this.#storeRestored(staged.genesis, votes)
      await this.#storeRestored(staged.genesis, entries)
      return this.#restoreProgress(staged.genesis)
    })
  }

  /** The page's entries, and the votes on them as entries of their own domain with the keys they are by: every one verified. */
  #checkedPage(genesis: DomainLogGenesis, page: RestorePage): { readonly entries: readonly (readonly [StoredLogEntry])[]; readonly votes: readonly (readonly [StoredLogEntry, Uint8Array])[] } {
    const spec = logRecordsOf(genesis).find(d=>d.domain===page.domain)
    const entries = page.entries ?? [], votes = page.votes ?? []
    if (!spec || !Array.isArray(entries) || !Array.isArray(votes) || entries.length + votes.length > RESTORE_PAGE_ENTRIES) throw new Error('RESTORE_PAGE_INVALID')
    const records = votesRecord(spec)
    return {
      votes: (votes as readonly GivenEntry[]).map(({ entry, key }) => {
        let read: ReturnType<typeof entryRow>
        try { read = entryRow(genesis.logId, records, entry) } catch (err) { throwHostFault(err); throw new Error('RESTORE_ENTRY_INVALID', { cause: err }) }
        if (!(key instanceof Uint8Array) || !entryHolds(read.outer, key)) throw new Error('RESTORE_ENTRY_INVALID')
        return [read.row, key] as const
      }),
      entries: (entries as readonly StoredLogEntry[]).map(entry => {
        if (entry?.domain !== page.domain || !validLogEntry(genesis,spec,entry)) throw new Error('RESTORE_ENTRY_INVALID')
        return [entry] as const
      }),
    }
  }

  /** Store the checked ones that aren't here yet, each at a fresh position; answers with those. */
  async #storeRestored(genesis: DomainLogGenesis, rows: readonly (readonly [entry: StoredLogEntry, key?: Uint8Array])[]): Promise<StoredLogEntry[]> {
    const { logId } = genesis, fresh: StoredLogEntry[] = []
    for (const [entry, key] of rows) {
      if (await this.#stored(logId, entry.domain, entry.factId)) continue
      if (key !== undefined) await this.#keepKey(logId, key)
      await this.#storeEntry(logId, entry, this.#maxFutureSkewMs(genesis, votedOn(entry.domain) ?? entry.domain))
      await this.#negentropy(logId, entry.domain).insert({ timestamp: entry.authorTime, id: entry.factId })
      fresh.push(entry)
    }
    return fresh
  }

  /** The log, if it is one that a device gave back and that still takes what others have beyond it. */
  async #restored(logId: string): Promise<HostLogState | null> {
    const log = this.#logs.get(logId) ?? await this.#load(logId)
    return log !== null && !log.deleted && log.restored ? log : null
  }

  #governs(log: HostLogState, by: PrincipalId): boolean {
    return capable(authorityGenesisOf(log.genesis), log.authority, by, 'govern', PAGE, this.#now())
  }

  /**
   * Add a page to a restored log, from a device that governs it. The log may have been given back by an older copy that
   * doesn't know this device yet. Then its authority entries wait apart, for this device alone, until together with the
   * log's own they show that it governs: they join the log then, and the other domains follow.
   */
  async #addRecords(log: HostLogState, page: RestorePage, by: PrincipalId): Promise<RestoreProgress> {
    const { genesis } = log, { logId } = genesis, waiting = LogStoreKeys.adding(logId, by)
    const { entries, votes } = this.#checkedPage(genesis, page)
    if (!this.#governs(log, by)) {
      if (page.domain !== AUTHORITY_DOMAIN) throw new Error('RESTORE_UNAUTHORIZED: only a device that governs the log adds to it')
      for (const [entry] of entries) if (!await this.#stored(logId, AUTHORITY_DOMAIN, entry.factId)) this.#put(waiting + entry.factId, entry)
      const rows = await this.#scan(waiting), added = rows.map(row => decodeRecord<StoredLogEntry>(row.value))
      const { registers } = await this.#authorityAt(log, undefined, added.flatMap(e => e.publicFact ?? []))
      if (!capable(authorityGenesisOf(genesis), registers, by, 'govern', PAGE, this.#now())) return {}
      for (const row of rows) this.#del(row.key)
      await this.#addAuthority(log, added.map(entry => [entry]))
    } else if (page.domain === AUTHORITY_DOMAIN) {
      await this.#addAuthority(log, entries)
    } else {
      const { withdrawn, hidden } = log.authority
      const bare = entries.map(([entry]): readonly [StoredLogEntry] => {
        const at = domainFactKey(page.domain, entry.factId)
        if (withdrawn.has(at)) { const { publicFact: _fact, encryptedEnvelope: _envelope, ...stub } = entry; return [stub] }
        if (!entry.publicFact && !entry.encryptedEnvelope && entry.pruned !== true && !hidden.has(at)) throw new Error('RESTORE_ENTRY_INVALID')
        return [entry]
      })
      for (const entry of await this.#storeRestored(genesis, bare)) await this.#countGuest(log, entry)
    }
    await this.#storeRestored(genesis, votes)
    return this.#restoreProgress(genesis)
  }

  /** Authority entries that a restored log lacked, whatever their dates: all of it is folded again, and what they withdraw or hide goes. */
  async #addAuthority(log: HostLogState, entries: readonly (readonly [StoredLogEntry])[]): Promise<void> {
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

  /** Index a guest's fact that came with a restore: the limits count it (log-guest-quota.ts), and it may carry a sign-in (signals). */
  async #countGuest(log: HostLogState, { domain, publicFact: fact }: StoredLogEntry): Promise<void> {
    const { genesis } = log, { logId } = genesis, spec = genesisRecordOf(genesis, domain)
    if (fact === undefined || spec === undefined || domainLabel(spec) !== 'public') return
    const id = computeFactId(fact), item = await this.#guestQuotaItemAt(log, id, fact)
    if (item === null) return
    this.#put(EntryKeys.guests(logId) + logTimeKey(item.t) + '-' + id, { id, domain, t: item.t, key: item.key, account: item.account, bytes: item.bytes } satisfies HeldGuestFact)
    const signedIn = item.account != null ? signedInGuestOf(fact) : null
    if (signedIn === null) return
    const key = EntryKeys.signedInGuest(logId, idOf(fact.author))
    this.#put(key, laterSignedInGuest(await this.#get<SignedInGuest>(key), signedIn))
  }

  /**
   * Open the staged log, as one that takes what other devices have beyond it and in which this service signs
   * nothing (`StoredLogMeta.restored`). For a device that added to such a log it is the end of that: nothing is staged.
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
      if (!mayRestore(authorityGenesisOf(genesis), state.registers, signerHex, this.#now())) {
        throw new Error('RESTORE_UNAUTHORIZED: only who governs the restored log opens it, or who made it while nobody who governs it was there')
      }
      for (const {domain} of genesis.domains) {
        for (const row of await this.#scan(EntryKeys.entries(logId,domain))) {
          const entry = decodeRecord<StoredLogEntry>(row.value)
          const at = domainFactKey(domain, entry.factId)
          if (state.registers.withdrawn.has(at)) {
            this.#stripBody(row.key, entry)
            await this.#nameContent(logId, contentNamer.entry(entry.factId), [])
          } else if (!entry.publicFact && !entry.encryptedEnvelope && entry.pruned !== true && !state.registers.hidden.has(at)) throw new Error('RESTORE_ENTRY_INVALID')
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
        if (!mayRestore(authorityGenesisOf(staged.genesis), state.registers, signerHex, this.#now())) {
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
    if (!this.#allows(log, checked.signerHex, 'write', log.genesis.logId)) {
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
      return checkpoint?.picture === undefined ? null : signedPicture(checkRoot(signersOf(logId, log.authority), domain, checkpoint.votes), logId, domain, checkpoint.picture,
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
  async relaySignalFrame(logId: string, frame: Uint8Array, to: string | null = null): Promise<{ readonly ring: string; readonly seq: number }> {
    const { author, topic, ring } = await this.#run(async () => {
      const log = await this.#getLog(logId)
      if (isPresenceTick(frame)) return this.#checkPresenceTick(log, frame, to)
      // On a private log no answer tells a stranger which it was, a frame under a wrong name or one that names nobody here
      let f: LogSignalFrame, sentKey: KeyHex | null = null
      for (let looked = false; ; looked = true) {
        try {
          const checked = decodeLogSignalFrame(frame, log.genesis.logId, id => this.#keysById.get(id as PrincipalId) ?? null)
          f = checkLogSignalFrame(checked)
          if (!checked.byKeyId) sentKey = bytesToHex(checked.authorKey) as KeyHex
          break
        } catch (error) {
          if (!(error instanceof LogSignalAuthorUnknownError)) throw new Error(isOpen(log.genesis) ? 'SIGNAL_REQUEST_INVALID' : 'SIGNAL_AUTHOR_UNKNOWN', { cause: error })
          if (looked || await this.#keyOf(log, error.keyId) === null) throw new Error('SIGNAL_AUTHOR_UNKNOWN', { cause: error })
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
      if (sentKey !== null) this.#rememberKey(f.author, sentKey)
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
  publicBatch?: { domain: string; facts: SignedFact[]; bytes: number } | null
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

/**
 * The service methods a remote caller may use by request: each takes only public data and the
 * caller's own signed facts and requests. Service-internal methods (join attestations, retention,
 * sweeping) are left out; a host exposes them only to its own operator. Signals are not requests:
 * a session sends and hears them on its signal stream (`LogServiceApi.watchSignals`).
 */
export const LOG_SERVICE_METHODS = [
  'info',
  'openLog',
  'boot',
  'submitAuthorityFact',
  'selfAdmit',
  'storeLockboxes',
  'fetchLockbox',
  'listLockboxes',
  'lockboxPresence',
  'standing',
  'submitEntry',
  'getLatestCheckpoint',
  'publishCheckpoint',
  'pullAfter',
  'certificatesAfter',
  'putCertificates',
  'submitEntries',
  'submitTogether',
  'reconcileUnsequenced',
  'entriesNamed',
  'keys',
  'publishExportedView',
  'draftExportedView',
  'proveExportedViewLookup',
  'proveExportedViewRange',
  'readExportedView',
  'genesisOf',
  'beginRestore',
  'restoreRecords',
  'completeRestore',
  'abortRestore',
  'deleteLog',
  'putContent',
  'getContent',
  'holdsContent',
] as const satisfies readonly (keyof LogService)[]

export type LogServiceMethod = (typeof LOG_SERVICE_METHODS)[number]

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
  readonly relaySignalFrame?: (logId: string, frame: Uint8Array, to?: string | null) => Promise<{ readonly ring: string; readonly seq: number }>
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
