import { assertGenesisRecords, domainLabel } from './domain-records.js'
import { evaluateLogAuthority, isWellFormedObservationCut, logTimeKey, validLogEntry, verifyCheckpointClaim, verifyExportedViewCutQuorum, type ExportedViewCut, type QuorumState } from './log-entries.js'
import { deriveInitialQuorumFromGenesis } from './release-track.js'
import { verifyReleaseObservation } from './release-observation.js'
import { anchorStatementHash, DEFAULT_SETTLEMENT, MAX_ANCHOR_COVERS, resolveSettlement, signAnchorStatement, verifyAnchorStatement, type AnchorCover, type AnchorStatement, type ResolvedSettlement } from './log-anchors.js'
import { assertKnownOptions, bytesToHex, compareBytes, equalBytes, hexToBytes, optionKeys, perfCount, perfMax, sha256Sync, utf8 } from '@chronolog/canonical'
import { LOG_PRESENCE_TOPIC } from './log-signals.js'
import { vInt, vString, type ReferenceResult } from '@chronolog/datalog'
import { computeFactId, encodeKernelCbor, importedFactOf, verifyEnvelopeOuter, validateDeclaredContent, flowRulePermitsRead, verifyOuterNoticeHeader, verifySignedFact, type EncryptedFactEnvelope, type FactPart, type FactLabel, type NegentropyMessage, type OuterNoticeHeader, type SignedFact } from '@chronolog/kernel'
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
import { guestQuotaExcluded, guestQuotaItem, guestQuotaLookBackMs, guestQuotaNewKey, guestQuotaWindow, type GuestQuotaItem } from './log-guest-quota.js'
import type { GuestQuotaCarried } from './log-session-checkpoint-format.js'
import { domainFactKey, factsNamedIn, historyRetentionOf, isBannedSigner, applyAuthorityFact, epochReaderExpired, partToAssertion, prepareAuthorityHooks, AUTHORITY_DOMAIN, domainPrivacyAt, AuthorityRegisters, evaluateAuthority, authorityStateOf, capable, deviceSubjectOf, opensGuestWrites, opensWrites, signsAs, signJoinAttestation, canonicalOrgGroups, validOrgGroups, MAX_ATTESTED_GROUPS, type JoinAttestation, verifyHostRequestSignature, accountBanSubject, guestStanding, guestContentStanding, isJoined, guestLimitsOf, canDecideDerivation, credentialOf, type HostRequestAction, type SignedHostRequest, laterSignedInGuest, guestMaySignal, signedInGuestOf, type SignedInGuest } from './datalog-authority.js'
import { RegisterRowOrder, registerRowAt, registerRowChanges, registerRowPath, registersFromRows } from './authority-index.js'
import { evaluateNotificationRules } from './notification-rules.js'
import { resourceTarget } from './log-authority-view.js'
import { can as canOn, PAGE } from '@chronolog/authority'
import { declaredContent } from './log-programs.js'
import { GENESIS_POSITION } from './domain-records.js'
import { domainFinalityAt, registryAt } from './datalog-authority.js'
import { laneSegments, SessionLanes, type LaneSegment } from './log-session-lane.js'
import { isSequencePolicy, packCertificate, sequenceBatchDigest, unpackCertificate, type PackedCertificate, type SequenceCertificate } from './settled-sequence.js'
import { NOTICE_RESULT_BYTES, NOTICE_RESULT_COUNT, packResults, packResultsFromNodes, type ResultNode } from './log-result-nodes.js'
import { encodeLogWire } from './log-wire.js'
import { NegentropyIndex } from './negentropy-index.js'
import type { AuthorityChange, DomainRecord, DomainLogGenesis, StoredLogEntry, LogCheckpoint, PublishedCheckpoint, PullAfterResponse, BootRequest, BootCheckpoint, BootResponse, NoticeSubscription, DeliveredNotice, PublishedExportView, ExportedViewPage, ExportedViewLookupBundle, ExportedViewRangeBundle, SubmitEntryResult, RestoreStep, RestoreProgress, RestorePage, TransferredCasNode, PutContentRequest, PendingEntry, RelayedSignal, LogServiceInfo, OpenLogParams, JointEntry, SubmitTogetherResult, AuthorityFactResult, CertificatePage } from './log-session-types.js'
import {
  type LogPrincipalIdentity,
  createLogIdentity,
  verifyBootAuthProof,
  type GroupLockbox,
  pseudonymHash,
} from './log-session-identity.js'
import { assertCreatorKey, assertForkBaseBeforeGenesis, familyAdmission, targetMatchesLog, computeGenesisLogId, authorityGenesisOf, logRecordsOf, genesisRecordOf, finalityOf, genesisRegistersOf } from './log-session-genesis.js'
import { MAX_LOCKBOX_PRESENCE, lockboxRecipientDigest, MAX_EXPORTED_VIEW_READ, EXPORTED_VIEW_PAGE_BYTES, RESTORE_PAGE_ENTRIES, DEFAULT_INGRESS_WINDOW_MS, REQUEST_FRESHNESS_MS, PULL_PAGE_ENTRIES, BOOT_DELTA_ENTRIES, SUBMIT_BATCH_ENTRIES, LOG_BATCH_BYTES, acceptsDeflate, LOG_SERVICE_CONTENT_BATCH_BYTES, LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES, LOG_CHANGED_SIGNAL, LOG_SERVICE_CONTENT_CLOSURE_NODES, LOG_SERVICE_CONTENT_READ_AHEAD, LOG_SERVICE_CONTENT_READ_AHEAD_MAX, LOG_SERVICE_HOLDS_CONTENT_HASHES, NOTICE_MAX_ENTRIES, PUT_CERTIFICATES_BATCH, noticeTag, noticeForGuest, type LogChangeNotice } from './log-session-wire-limits.js'
import { ContentState, contentNamer, LogStoreKeys, type ContentMark, type StoredRestore, encodeRecord, decodeRecord, type StoredAuthority, type StoredRegisterRecord, type StoredRegisters, type StoredLogMeta } from './log-session-storage.js'
import {
  LogSignalAuthorUnknownError, atReceiverClock, checkPresenceChain, decodePresenceTick, isPresenceTick, signalClockOffset, signalKeyId, signalRecipientDigest, verifyLogSignalFrame,
  type LogSignalFrame, type PresenceTick,
} from './log-signal-frame.js'
/** A guest fact the service counts (`EntryKeys.guests`); its limits are those of the authority as it stands when it is counted. */
type HeldGuestFact = Omit<GuestQuotaCarried, 'limits'> & { readonly domain: string }

interface HostLogState {
  readonly genesis: DomainLogGenesis
  /** The authority registers folded in authored order from every authority fact held (provisional: replicas decide finality). */
  authority: AuthorityRegisters
  authorityEval: ReferenceResult
  authorityEvalFor: AuthorityRegisters
  /** The authored-order fold behind `authority`, built on first use and dropped when an authority fact arrives. */
  fold: AuthorityFold | null
  /** The can-index root and the service's claim for it, at the latest authority statement. */
  authorityRoot: string
  /** Ingress events of the current rate window only. */
  ingressEvents: Array<{ readonly principal: string; readonly eventId: string; readonly time: number }>
  readonly subscriptions: Map<string, NoticeSubscription>
  deleted: boolean
}

/** The authority domain folded in authored order: the registers after each author time. */
interface AuthorityFold {
  /** Ascending author times, each with the registers after every fact at or before it. */
  readonly times: readonly number[]
  readonly registers: readonly AuthorityRegisters[]
  readonly latestTimeMs: number
  /** Keys known to hold (or not) an anchoring role at some authority state (`#maySign`). */
  readonly signers: Map<string, boolean>
}

/** What this service, as a policy signer, has anchored of one domain (`anchor`). */
interface AnchorDuty {
  readonly seq: number
  readonly prev: string | null
  readonly lastAtMs: number | null
  /** The entry cursor (storage order) through which entries were listed or deferred. */
  readonly cursor: string
  /** Entries dated ahead of the clock when reached: listed once due. */
  readonly deferred: readonly AnchorCover[]
  /** When a statement next closes a window behind a listed entry (null: none open). */
  readonly closeAtMs: number | null
  /**
   * Author times of entries reached (the time reached if hidden), ascending and thinned out
   * (`markWrites`): every other domain this service signs is sealed past each (`#sealDomains`).
   */
  readonly marks?: readonly number[]
}
/** A domain of a log this service signs for: how long a fact of it waits, and the policy this service signs it by (null: others do). */
interface AnchoredDomain { readonly domain: string; readonly windowMs: number; readonly signs: ResolvedSettlement | null }
const NO_DUTY: AnchorDuty = { seq: 0, prev: null, lastAtMs: null, cursor: '', deferred: [], closeAtMs: null }

/** Most entries a run of `anchor` lists of one domain, and reads of one that others sign. */
const ANCHOR_RUN_ENTRIES = 16 * MAX_ANCHOR_COVERS, WATCH_RUN_ENTRIES = 4096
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

/** Where entries, their author-time index, anchors and anchoring duties live, beside `LogStoreKeys`. */
const EntryKeys = {
  /** Entries in storage order (the service's own sequence, an unsigned paging cursor). */
  entries: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/e/`,
  /** Entries by the author time they show (hidden ones by when they could at latest be dated). */
  byTime: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/t/`,
  anchors: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/a/`,
  anchorHash: (logId: string, domain: string, hash: string) => `${LogStoreKeys.domain(logId, domain)}/ah/${hash}`,
  /** How many distinct statements one signer's chain holds at one position (two prove equivocation). */
  anchorSlot: (logId: string, domain: string, signer: string, seq: number) =>
    `${LogStoreKeys.domain(logId, domain)}/as/${bytesToHex(sha256Sync(utf8(signer))).slice(0, 32)}/${logTimeKey(seq)}`,
  /** Certificates of a `settled-sequence` domain, by height and batch digest. */
  certificates: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/qc/`,
  /** The certificates one height holds (two prove the members' fault). */
  certificateSlot: (logId: string, domain: string, height: number) => `${LogStoreKeys.domain(logId, domain)}/qs/${logTimeKey(height)}`,
  certificateTip: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/qt`,
  /** The heights that hold certificates of two batches (evidence), as the keys of both. */
  contested: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/qe/`,
  duty: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/duty`,
  /** The logs that owe a statement with no further write, and when (service clock): a service that starts wakes just these. */
  owed: 'anchor-owed/',
  nextAnchor: (logId: string) => `anchor-owed/${logId}`,
  checkpoint: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}cp/${encodeURIComponent(domain)}`,
  /** Set while the domain's current checkpoint may still hold what the log withdrew or hid since: its bundle goes with the next one. */
  outdatedCheckpoint: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}cpo/${encodeURIComponent(domain)}`,
  pruned: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}pruned/${encodeURIComponent(domain)}`,
  /** Guest facts held, by author time (log-guest-quota.ts): what the guest limits count. */
  guests: (logId: string) => `${LogStoreKeys.log(logId)}gq/`,
  /** The latest sign-in a guest's accepted facts carried (`SignedInGuest`), by signer: who may use signals as a signed-in guest. */
  signedInGuest: (logId: string, signerHex: string) => `${LogStoreKeys.log(logId)}sg/${signerHex}`,
} as const

/** What a `publish_export` request describes: the whole view, or `changes` to its latest cut (O(changed) for the service). */
export interface ExportedViewBody {
  readonly domain: string
  readonly viewName: string
  readonly entries?: readonly (readonly [string, Uint8Array])[]
  readonly changes?: { readonly set: readonly (readonly [string, Uint8Array])[]; readonly removed: readonly string[] }
  readonly keyMode?: ProllyKeyMode
}

/** Most statements one `putAnchors` call takes. */
export const PUT_ANCHORS_BATCH = 256
/** Most roots of content one checkpoint's state may name. */
const MAX_CHECKPOINT_CONTENT = 65_536

/** The content a stored entry declares (`declaredContent`; a sealed one's rides in clear on its envelope). */
function entryContent(entry: StoredLogEntry): readonly string[] {
  return entry.publicFact !== undefined ? declaredContent(entry.publicFact) : entry.encryptedEnvelope?.content ?? []
}


/** Most contradicting certificates one page carries. */
const MAX_EVIDENCE_CERTIFICATES = 8
/** Most bytes of a finality verifier's program. */
const MAX_VERIFIER_BODY_BYTES = 16 << 20

const NO_CONTENT: ContentMark = [ContentState.NONE, 0, 0]
/** How long an upload may take until a root takes its nodes in. */
const LOOSE_CONTENT_MS = 24 * 60 * 60 * 1000
/** Nodes read together while content is dropped. */
const CONTENT_DROP_PARALLEL = 32

const SEQ_CURSOR = /^s(\d{15})$/u
const TIME_CURSOR = /^t(\d{15})\.(\d{15}-(?:[0-9a-f]{64}|~))$/u
const ANCHOR_CURSOR = /^\d{15}$/u
/** Most signers one pull names where it starts their chains (`pullAfter`'s `anchorsFrom`). */
const MAX_ANCHORS_FROM = 256

/**
 * A pull's `anchorsFrom`: per signer (the SHA-256 of its key, hex), the first seq it wants, its
 * chain started at a checkpoint's head (docs/FINALITY.md "Statements from a checkpoint").
 */
function anchorsFromOf(given: unknown): ReadonlyMap<string, number> | undefined {
  if (given === undefined) return undefined
  if (!Array.isArray(given) || given.length > MAX_ANCHORS_FROM) throw new Error('ANCHORS_FROM_INVALID')
  const out = new Map<string, number>()
  for (const item of given as unknown[]) {
    if (!Array.isArray(item) || item.length !== 2 || typeof item[0] !== 'string' || !/^[0-9a-f]{64}$/u.test(item[0]) || !Number.isSafeInteger(item[1]) || (item[1] as number) < 0) throw new Error('ANCHORS_FROM_INVALID')
    out.set(item[0], item[1] as number)
  }
  return out
}
/** A device's own id for one log (`LogSessionStore.deviceId`): 128 random bits, hex. */
const DEVICE_ID = /^[0-9a-f]{32}$/u

/** The author time an entry shows, or null when its envelope hides it. */
function shownAuthorTime(entry: Pick<StoredLogEntry, 'publicFact' | 'encryptedEnvelope'>): number | null {
  const t = entry.publicFact?.authorTime ?? entry.encryptedEnvelope?.authorTime
  return typeof t === 'number' && Number.isSafeInteger(t) && t >= 0 ? t : null
}

/** A `submitEntries` call waiting in its domain's queue. */
interface SubmitWaiter {
  readonly items: readonly { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope }[]
  readonly resolve: (results: readonly SubmitEntryResult[]) => void
  readonly reject: (err: unknown) => void
}

/** `new LogService(options)`. An unknown key is refused (`OPTION_UNKNOWN:<key>`). */
export interface LogServiceOptions {
  readonly identity?: LogPrincipalIdentity
  readonly store?: BytesStore
  readonly now?: () => number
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
   * Sign anchor statements for logs whose settlement policy names this service's key, after they
   * change and when a window closes (default true). `false`: only when `anchor` is called.
   */
  readonly autoAnchor?: boolean
  /**
   * Public content held beyond any one log: an operator's store of admitted images, shared by every
   * log it hosts (docs/PERFORMANCE.md#shared-content-one-copy-per-host). `getContent` reads through to it,
   * `holdsContent` and the declared-content check take its whole graphs as held, and `putContent`
   * accepts its roots. The service never writes or deletes it.
   */
  readonly sharedContent?: SharedContentSource
  /**
   * Optional bounded cache of immutable `(logId, authorityRoot)` register + evaluation snapshots
   * (`createLogAuthorityCache`), shared across stateless per-request `LogService` instances in one
   * isolate so repeated requests skip scanning register rows and re-evaluating Datalog authority.
   */
  readonly authorityCache?: LogAuthorityCache
}

/** Opaque isolate-scoped cache of immutable `(logId, authorityRoot)` authority snapshots. */
export interface LogAuthorityCache {
  readonly maxEntries: number
  readonly entries: Map<string, {
    readonly stored: StoredRegisters
    readonly authorityEval: ReferenceResult
    fold?: { readonly times: readonly number[]; readonly registers: readonly AuthorityRegisters[]; readonly latestTimeMs: number }
  }>
}

/** Create a bounded cache of immutable `(logId, authorityRoot)` authority snapshots for stateless hosts. */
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

const LOG_SERVICE_OPTIONS = optionKeys<LogServiceOptions>()(['identity', 'store', 'now', 'suspendedAccount', 'batchWindowMs', 'prefetch', 'autoAnchor', 'sharedContent', 'authorityCache'])

/**
 * The service stores and relays signed facts and serves content, checkpoints, views and notices. It
 * orders nothing and finalizes nothing: readers fold facts in authored order and decide finality from
 * the anchor statements of the log's settlement policy (docs/FINALITY.md). The service signs those
 * statements only when the policy names its key; its storage sequence is an unsigned paging cursor.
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
  return canDecideDerivation(authorityGenesisOf(log.genesis), log.authority, bytesToHex(fact.author), { fact, timeMs: fact.authorTime ?? 0 })
}

/** Undoes a joint write (`submitTogether`): the entry refused, and why. */
class JointRefusal extends Error {
  constructor(readonly index: number, readonly refusal: Extract<SubmitTogetherResult, { readonly ok: false }>['refusal']) {
    super(`${refusal.code}${'reason' in refusal ? `: ${refusal.reason}` : ''}`)
  }
}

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
  readonly store: BytesStore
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
  readonly #readNonces = new Map<string, number>()
  #pendingReadNonce: readonly [string, number] | null = null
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
  readonly #autoAnchor: boolean
  /** The next anchoring pass scheduled per log (`#scheduleAnchor`). */
  readonly #anchorTimers = new Map<string, { readonly at: number; readonly timer: ReturnType<typeof setTimeout> }>()

  constructor(options?: LogServiceOptions) {
    assertKnownOptions(options, LOG_SERVICE_OPTIONS, 'LogService')
    this.#now = options?.now ?? Date.now
    this.#autoAnchor = options?.autoAnchor ?? true
    this.#prefetch = options?.prefetch ?? null
    this.#batchWindowMs = Math.max(0, Math.min(10_000, Math.floor(options?.batchWindowMs ?? 0)))
    this.#suspendedAccount = options?.suspendedAccount ?? null
    this.identity = options?.identity ?? createLogIdentity()
    this.store = options?.store ?? new MemoryBytesStore()
    if (!this.store.conditionalBatch || !this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must write a batch in one step and iterate prefixes')
    this.cas = new ContentAddressedStore({ store: this.store })
    this.#cas = new ContentAddressedStore({ store: this.#callStore })
    const shared = options?.sharedContent
    this.#shared = shared === undefined ? null : {
      cas: new ContentAddressedStore({ store: shared.store }),
      holdsWhole: hash => shared.holdsWhole(hash),
      ...(shared.holdsManyWhole !== undefined ? { holdsManyWhole: (hashes: readonly string[]) => shared.holdsManyWhole!(hashes) } : {}),
    }
    this.#authorityCache = options?.authorityCache ?? null
    if (this.#autoAnchor) void this.#resumeAnchors().catch(() => undefined)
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
        if (tx.size > 0) await this.store.conditionalBatch!(null, [...tx].map(([key, value]) => ({ key, value })))
        if (this.#pendingReadNonce !== null) this.#readNonces.set(...this.#pendingReadNonce)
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
        this.#pendingReadNonce = null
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
    for await (const e of this.store.iteratePrefix!(prefix)) out.set(e.key, e.value)
    for (const [key, value] of this.#tx ?? []) {
      if (!key.startsWith(prefix)) continue
      if (value === null) out.delete(key)
      else out.set(key, value)
    }
    return [...out.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([key, value]) => ({ key, value }))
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

  /** The next storage position. */
  async #nextSeq(): Promise<number> {
    if (this.#seq === null) this.#seq = (await this.#get<number>(LogStoreKeys.seq)) ?? 0
    this.#seq += 1
    this.#put(LogStoreKeys.seq, this.#seq)
    return this.#seq
  }

  #saveMeta(log: HostLogState): void {
    const meta: StoredLogMeta = { genesis: log.genesis, deleted: log.deleted }
    this.#put(LogStoreKeys.meta(log.genesis.logId), meta)
  }

  #saveAuthority(log: HostLogState): void {
    const auth: StoredAuthority = { root: log.authorityRoot }
    this.#put(LogStoreKeys.auth(log.genesis.logId), auth)
    this.#storedRegisters.set(log, this.#putRegisterRows(log.genesis.logId, this.#storedRegisters.get(log) ?? null, log.authority))
  }

  /** Registers each cached log's store rows hold (a log stored before this call writes only rows that changed). */
  readonly #storedRegisters = new WeakMap<HostLogState, StoredRegisters>()

  /** Store the register rows `registers` changed since `stored` (null: every row). */
  #putRegisterRows(logId: string, stored: StoredRegisters | null, registers: AuthorityRegisters): StoredRegisters {
    const order = stored?.order ?? new RegisterRowOrder()
    for (const { row, ordinal } of order.place(registers, registerRowChanges(stored?.registers ?? null, registers))) {
      const key = LogStoreKeys.authorityRow(logId, registerRowPath(row))
      if (row.value === undefined) this.#del(key)
      else this.#put(key, (ordinal === undefined ? { v: row.value } : { o: ordinal, v: row.value }) satisfies StoredRegisterRecord)
    }
    return { registers, order }
  }

  /** The registers a log's store rows hold. */
  async #readRegisterRows(logId: string): Promise<StoredRegisters> {
    const prefix = LogStoreKeys.authorityRows(logId)
    const rows = (await this.#scan(prefix)).map(e => {
      const rec = decodeRecord<StoredRegisterRecord>(e.value)
      return { row: registerRowAt(e.key.slice(prefix.length), rec.v), ...(rec.o !== undefined ? { ordinal: rec.o } : {}) }
    })
    return { registers: registersFromRows(rows), order: RegisterRowOrder.of(rows) }
  }

  readonly #appended = new Set<string>()
  /**
   * Per log, what its next notice names (`LogChangeNotice`): the tags of the entries stored since the
   * last one, public ones apart from the others (by domain), each part `null` once more than
   * `NOTICE_MAX_ENTRIES` or after a restore (a listener then syncs), and whether lockboxes or
   * statements were stored.
   */
  readonly #announced = new Map<string, Announced>()

  #announce(logId: string): Announced {
    let a = this.#announced.get(logId)
    if (a === undefined) this.#announced.set(logId, a = { entries: [], sealed: new Map(), sealedCount: 0, lockboxes: false, statements: false })
    return a
  }

  /**
   * Tell a host's pushed listeners (`signalListener`) that these logs hold new facts, anchors or
   * key lockboxes (and run this service's anchoring duty for them): a `$log`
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
    for (const logId of logs) this.#scheduleAnchor(logId, 0)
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
        ...(announced?.statements === true ? { statements: true } : {}),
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
        seq: ring.seq, from: signalKeyId(this.identity.publicKeyHex), to: null, topic: LOG_CHANGED_SIGNAL, payload, sentAtMs: this.#now(),
        ...(liveBatch !== undefined ? { publicBatch: liveBatch } : {}),
      }, log)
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

  #cacheAuthority(logId: string, root: string, stored: StoredRegisters, authorityEval: ReferenceResult): void {
    const cache = this.#authorityCache
    if (cache === null || !root) return
    const key = `${logId}:${root}`
    cache.entries.delete(key)
    cache.entries.set(key, {
      stored: { registers: stored.registers.clone(), order: stored.order.clone() },
      authorityEval,
    })
    while (cache.entries.size > cache.maxEntries) {
      const oldest = cache.entries.keys().next().value
      if (oldest === undefined) break
      cache.entries.delete(oldest)
    }
  }

  async #load(logId: string): Promise<HostLogState | null> {
    let meta: StoredLogMeta | null
    let auth: StoredAuthority | null
    let ingress: HostLogState['ingressEvents'] | null
    let stored: StoredRegisters
    let subscriptionRows: BytesStoreEntry[]
    let authorityEval: ReferenceResult
    let cachedFold: AuthorityFold | null = null
    if (this.#authorityCache !== null) {
      const [loadedMeta, loadedAuth, loadedIngress, loadedSubs] = await readTogether(
        this.#get<StoredLogMeta>(LogStoreKeys.meta(logId)),
        this.#get<StoredAuthority>(LogStoreKeys.auth(logId)),
        this.#get<HostLogState['ingressEvents']>(LogStoreKeys.ingress(logId)),
        this.#scan(LogStoreKeys.subscriptions(logId)),
      )
      meta = loadedMeta
      if (meta === null || meta.deleted) return null
      auth = loadedAuth
      ingress = loadedIngress
      subscriptionRows = loadedSubs
      if (auth === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}`)
      const cacheKey = `${logId}:${auth.root}`
      const hit = this.#authorityCache.entries.get(cacheKey)
      if (hit !== undefined) {
        this.#authorityCache.entries.delete(cacheKey)
        this.#authorityCache.entries.set(cacheKey, hit)
        stored = { registers: hit.stored.registers.clone(), order: hit.stored.order.clone() }
        authorityEval = hit.authorityEval
        if (hit.fold !== undefined) {
          cachedFold = { times: hit.fold.times, registers: hit.fold.registers, latestTimeMs: hit.fold.latestTimeMs, signers: new Map() }
        }
      } else {
        stored = await this.#readRegisterRows(logId)
        authorityEval = evaluateAuthority(authorityGenesisOf(meta.genesis), stored.registers)
        this.#cacheAuthority(logId, auth.root, stored, authorityEval)
      }
    } else {
      meta = await this.#get<StoredLogMeta>(LogStoreKeys.meta(logId))
      // A deleted log keeps only its meta record: it is not found until restored (`beginRestore`)
      if (meta === null || meta.deleted) return null
      const [loadedAuth, loadedIngress, loadedStored, loadedSubs] = await readTogether(
        this.#get<StoredAuthority>(LogStoreKeys.auth(logId)),
        this.#get<HostLogState['ingressEvents']>(LogStoreKeys.ingress(logId)),
        this.#readRegisterRows(logId),
        this.#scan(LogStoreKeys.subscriptions(logId)),
      )
      auth = loadedAuth
      ingress = loadedIngress
      stored = loadedStored
      subscriptionRows = loadedSubs
      if (auth === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}`)
      authorityEval = evaluateAuthority(authorityGenesisOf(meta.genesis), stored.registers)
    }
    const genesis = meta.genesis
    const subscriptions = new Map<string, NoticeSubscription>()
    for (const e of subscriptionRows) {
      const sub = decodeRecord<NoticeSubscription>(e.value)
      subscriptions.set(sub.subscriptionId, sub)
    }
    const authority = stored.registers
    const log: HostLogState = {
      genesis,
      authority,
      // The evaluation the latest authority statement settled, at its time
      authorityEval,
      authorityEvalFor: authority,
      fold: cachedFold,
      authorityRoot: auth.root,
      ingressEvents: ingress ?? [],
      subscriptions,
      deleted: meta.deleted,
    }
    this.#storedRegisters.set(log, stored)
    this.#touched.add(logId)
    this.#logs.set(logId, log)
    // A service that comes up again still owes what it owed: nobody has to write first
    this.#scheduleAnchor(logId, 0)
    return log
  }

  /** A domain's Negentropy index, read and written within the call in progress. */
  #negentropy(logId: string, domain: string): NegentropyIndex {
    return new NegentropyIndex({ get: key => this.#get(key), put: (key, value) => this.#put(key, value) }, LogStoreKeys.negentropy(logId, domain))
  }

  #putLockbox(log: HostLogState, lb: GroupLockbox): void {
    const logId = log.genesis.logId
    this.#put(LogStoreKeys.lockbox(logId, lb.group, lb.epoch, lb.recipientHex), lb)
    this.#put(LogStoreKeys.recipientLockbox(logId, lb.recipientHex, lb.group, lb.epoch), lb)
  }

  // --- Opening a log ---

  /** Same flow rule as every other participant — no `blindHostMode` flag anywhere. */
  canReadLabel(label: FactLabel): boolean {
    return flowRulePermitsRead('public', label) && this.heldLabels.has(label)
  }

  /**
   * The service clock (a hint: nothing is judged by it), the key it signs anchors with when a log's
   * settlement policy names it (`notaryPolicy(anchorKeyHex)`), and the key it signs guest join
   * attestations with (a log's default `trustedIssuers`).
   */
  info(): LogServiceInfo & { readonly anchorKeyHex: string; readonly issuerPublicKeyHex: string } {
    return { nowMs: this.#now(), anchorKeyHex: this.identity.publicKeyHex, issuerPublicKeyHex: this.identity.publicKeyHex }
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
    const { genesis } = params
    if (genesis.v !== 2 || computeGenesisLogId(genesis) !== genesis.logId) {
      throw new Error('GENESIS_INVALID: the log id does not hash the genesis')
    }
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
      genesis, authority: registers, authorityEval: initialEval, authorityEvalFor: registers, fold: null,
      authorityRoot: '', subscriptions: new Map(), ingressEvents: [], deleted: false,
    }
    this.#touched.add(logId)
    this.#logs.set(logId, log)
    this.#saveMeta(log)
    this.#saveAuthorityRoot(log)
    await this.#nameContent(logId, contentNamer.genesis, contentResourceHashes([genesis]))
    await this.#submitTogether(logId, params)
    return genesis
  }

  // --- Groups and lockboxes ---

  /** Epoch state of a key group, from the authority registers. */
  #groupEpochs(log: HostLogState, group: string): { readonly currentEpoch: number; readonly minWriteEpoch: number } {
    const g = log.authority.groups.get(group)
    return g ? { currentEpoch: g.currentEpoch, minWriteEpoch: g.minWriteEpoch } : { currentEpoch: 0, minWriteEpoch: 1 }
  }

  /**
   * Check lockboxes against their epochs' on-log key commitments: one that names an unknown epoch
   * or another key fails the whole batch. A slot (group, epoch, recipient) is written once: a
   * lockbox for a slot already filled, or filled earlier in the same batch, is answered as present
   * and the box already kept stays (two devices delivering the same key at once both succeed).
   * `fresh` are the lockboxes to keep; `present` the batch indexes of slots already filled.
   */
  async #checkLockboxes(
    log: HostLogState,
    registers: AuthorityRegisters,
    lockboxes: readonly GroupLockbox[],
  ): Promise<
    | { readonly ok: true; readonly fresh: readonly GroupLockbox[]; readonly present: readonly number[] }
    | { readonly ok: false; readonly reason: string }
  > {
    const fresh: GroupLockbox[] = []
    const present: number[] = []
    const slots = new Set<string>()
    for (const [i, lb] of lockboxes.entries()) {
      const commitment = registers.groups.get(lb.group)?.commitments.get(lb.epoch)
      if (commitment === undefined) return { ok: false, reason: `LOCKBOX_EPOCH_UNKNOWN:${lb.group}@${lb.epoch}` }
      if (commitment !== lb.keyCommitment) return { ok: false, reason: `LOCKBOX_COMMITMENT_MISMATCH:${lb.group}@${lb.epoch}` }
      const slot = LogStoreKeys.lockbox(log.genesis.logId, lb.group, lb.epoch, lb.recipientHex)
      if (slots.has(slot) || (await this.#get<GroupLockbox>(slot)) !== null) {
        present.push(i)
        continue
      }
      slots.add(slot)
      fresh.push(lb)
    }
    return { ok: true, fresh, present }
  }

  /**
   * Check a signed service request: signature, log, action, issued within `REQUEST_FRESHNESS_MS` of
   * the service clock, a nonce not seen before, and the signer's capability (`need === null` skips
   * the capability check). Mutation nonces survive a restart; read nonces last for this service's lifetime at most.
   */
  async #checkRequest(
    log: HostLogState,
    req: SignedHostRequest,
    action: HostRequestAction,
    need: string | null,
    readOnly = action === 'pull' || action === 'fetch_lockbox' || action === 'list_lockboxes' || action === 'lockbox_presence',
  ): Promise<{ readonly ok: true; readonly signerHex: string } | { readonly ok: false; readonly reason: string }> {
    if (req.action !== action || req.logId !== log.genesis.logId) return { ok: false, reason: 'REQUEST_MISMATCH' }
    if (!verifyHostRequestSignature(req)) return { ok: false, reason: 'REQUEST_SIGNATURE_INVALID' }
    const signerHex = bytesToHex(req.signer)
    if (this.#isSuspended(log, signerHex)) return { ok: false, reason: 'PRINCIPAL_SUSPENDED' }
    const nonceKey = `request:${log.genesis.logId}:${signerHex}:${req.nonce}`
    const fresh = await this.#checkFresh(nonceKey, req.issuedAtMs, readOnly)
    if (fresh !== null) return { ok: false, reason: `REQUEST_${fresh}` }
    if (need !== null && !this.#allows(log, signerHex, need, log.genesis.logId)) {
      return { ok: false, reason: `REQUEST_UNAUTHORIZED:${need}` }
    }
    this.#useNonce(nonceKey, req.issuedAtMs, readOnly)
    return { ok: true, signerHex }
  }

  /** Whether the host suspended the account `principalHex` acts for on this log. */
  #isSuspended(log: HostLogState, principalHex: string): boolean {
    if (this.#suspendedAccount === null) return false
    const account = log.authority.accounts.get(principalHex) ?? log.authority.settledJoins.get(principalHex)
    return account !== undefined && this.#suspendedAccount(log.genesis.logId, account)
  }

  /** Refuse a stale or replayed proof, or a read we cannot remember without dropping a live nonce. */
  async #checkFresh(nonceKey: string, issuedAtMs: number, readOnly = false): Promise<'STALE' | 'REPLAYED' | 'NONCE_CAPACITY' | null> {
    const now = this.#now()
    if (!Number.isFinite(issuedAtMs) || Math.abs(now - issuedAtMs) > REQUEST_FRESHNESS_MS) return 'STALE'
    if (readOnly) {
      if ((this.#readNonces.get(nonceKey) ?? -Infinity) > now) return 'REPLAYED'
      if (this.#readNonces.size >= 8192) {
        for (const [key, expires] of this.#readNonces) if (expires <= now) this.#readNonces.delete(key)
        if (this.#readNonces.size >= 8192) return 'NONCE_CAPACITY'
      }
      return null
    }
    if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
    let removed = 0
    for await (const e of this.store.iteratePrefix('nonce-expiry/', { before: LogStoreKeys.nonceExpiry(now, ''), limit: 64 })) {
      const staleAt = Number(e.key.slice('nonce-expiry/'.length, 'nonce-expiry/'.length + 15))
      if (staleAt >= now) break
      this.#del(e.key)
      this.#del(`nonce/${e.key.slice('nonce-expiry/'.length + 16)}`)
      if (++removed >= 64) break
    }
    const staleAt = await this.#get<number>(LogStoreKeys.nonce(nonceKey))
    if (staleAt === null) return null
    if (staleAt >= now) return 'REPLAYED'
    // If the bounded sweep did not reach this key, retire its old expiry before reusing it.
    this.#del(LogStoreKeys.nonceExpiry(staleAt, nonceKey))
    return null
  }

  #useNonce(nonceKey: string, issuedAtMs: number, readOnly = false): void {
    const staleAt = issuedAtMs + REQUEST_FRESHNESS_MS
    if (readOnly) {
      // Freshness includes the final millisecond; the nonce expires just after it.
      this.#pendingReadNonce = [nonceKey, staleAt + 1]
      return
    }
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
        if (typeof lb?.recipientHex !== 'string' || !/^[0-9a-f]{3904}$/u.test(lb.recipientHex)) {
          return { ok: false, reason: 'LOCKBOX_RECIPIENT_INVALID' }
        }
        if (!canDistribute && lb.recipientHex !== checked.signerHex) {
          return { ok: false, reason: 'LOCKBOX_UNAUTHORIZED_RECIPIENT' }
        }
      }
      const boxes = await this.#checkLockboxes(log, log.authority, lockboxes)
      if (!boxes.ok) return boxes
      for (const lb of boxes.fresh) this.#putLockbox(log, lb)
      // A member waiting for its key hears of it as of a new fact (it has no timer while pushed)
      if (boxes.fresh.length > 0) {
        this.#appended.add(logId)
        this.#announce(logId).lockboxes = true
      }
      return { ok: true as const, present: boxes.present }
    })
  }

  /**
   * A recipient's sealed lockbox for a group epoch. A lockbox opens only for its recipient, but
   * whether one exists says who is in a group: a log any of whose domains seals author times
   * (`DomainPrivacy.authorTime`) answers only a request signed by the recipient or by a key courier
   * (`deliver_keys`).
   */
  fetchLockbox(
    logId: string,
    group: string,
    epoch: number,
    recipientHex: string,
    options?: { readonly reader?: SignedHostRequest<{ readonly group: string; readonly epoch: number; readonly recipientHex: string }> },
  ): Promise<GroupLockbox | null> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      if (this.#hidesMetadata(log) || options?.reader !== undefined) {
        const reader = options?.reader
        if (reader === undefined) throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: this log answers signed lockbox requests only')
        const body = reader.body as { group?: unknown; epoch?: unknown; recipientHex?: unknown } | null
        if (body?.group !== group || body.epoch !== epoch || body.recipientHex !== recipientHex) throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: REQUEST_MISMATCH')
        const checked = await this.#checkRequest(log, reader, 'fetch_lockbox', null)
        if (!checked.ok) throw new Error(checked.reason)
        if (checked.signerHex !== recipientHex && !this.#allows(log, checked.signerHex, 'courier', logId)) {
          throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only the recipient or a key courier')
        }
      }
      return this.#get<GroupLockbox>(LogStoreKeys.lockbox(logId, group, epoch, recipientHex))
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
      if (typeof recipientHex !== 'string' || !/^[0-9a-f]{3904}$/u.test(recipientHex)) throw new Error('LOCKBOX_RECIPIENT_INVALID')
      if (checked.signerHex !== recipientHex && !this.#allows(log, checked.signerHex, 'courier', logId)) {
        throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only the recipient or a key courier')
      }
      return this.#lockboxesFor(log, recipientHex)
    })
  }

  /**
   * Which recipients already hold a lockbox for each group epoch asked about: what a device that
   * delivers keys (`admit`, `deliver_keys`) checks before sealing, in one request for up to
   * `MAX_LOCKBOX_PRESENCE` recipients (named by `lockboxRecipientDigest`, not by their keys).
   * Returns, for each epoch asked about, the digests that hold one.
   */
  lockboxPresence(
    logId: string,
    request: SignedHostRequest<{ readonly epochs: readonly { readonly group: string; readonly epoch: number; readonly recipients: readonly string[] }[] }>,
  ): Promise<readonly (readonly string[])[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'lockbox_presence', null)
      if (!checked.ok) throw new Error(checked.reason)
      if (!['admit', 'courier'].some(a => this.#allows(log, checked.signerHex, a, logId))) {
        throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only a device that delivers keys')
      }
      const epochs: readonly unknown[] = Array.isArray(request.body?.epochs) ? request.body.epochs : []
      const asked = epochs.map(e => {
        const { group, epoch, recipients } = (e ?? {}) as { group?: unknown; epoch?: unknown; recipients?: unknown }
        if (typeof group !== 'string' || typeof epoch !== 'number' || !Number.isSafeInteger(epoch) || !Array.isArray(recipients)) {
          throw new Error('LOCKBOX_PRESENCE_INVALID')
        }
        return { group, epoch, recipients: recipients as readonly unknown[] }
      })
      if (asked.reduce((n, e) => n + e.recipients.length, 0) > MAX_LOCKBOX_PRESENCE) {
        throw new Error(`LOCKBOX_PRESENCE_INVALID: at most ${MAX_LOCKBOX_PRESENCE} recipients`)
      }
      const held: string[][] = []
      for (const { group, epoch, recipients } of asked) {
        // One scan of the epoch's lockboxes, whatever the number of recipients asked about
        const prefix = LogStoreKeys.lockbox(logId, group, epoch, '')
        const present = new Set((await this.#scan(prefix)).map(e => lockboxRecipientDigest(e.key.slice(prefix.length))))
        held.push(recipients.filter((r): r is string => typeof r === 'string' && present.has(r)))
      }
      return held
    })
  }

  getGroupEpochInfo(logId: string, group: string): Promise<{ readonly currentEpoch: number; readonly minWriteEpoch: number }> {
    return this.#run(async () => this.#groupEpochs(await this.#getLog(logId), group))
  }

  /**
   * Evaluate Datalog `FUEL_AND_NOTIFICATIONS_RULES` (tumbling ingress rate windows, bad_notice
   * revocation) for `subject` alone (`evaluateNotificationRules`): O(its events and reports).
   */
  #evaluateNotificationsAndRateDatalog(
    log: HostLogState,
    group: string,
    nowMs: number,
    subject: string,
    /** Rate `subject` whether or not it holds the label (a hidden sender's pseudonym, which never does). */
    rateAlone = false,
  ): ReferenceResult {
    const logId = log.genesis.logId
    return evaluateNotificationRules({
      group,
      nowMs,
      rateLimit: log.genesis.ingressRateLimit?.maxPerWindow ?? 10_000,
      windowMs: log.genesis.ingressRateLimit?.windowMs ?? DEFAULT_INGRESS_WINDOW_MS,
      badNoticeThreshold: log.genesis.badNoticeThreshold,
      isActive: p => !log.authority.revoked.has(p) && this.#allows(log, p, 'read', logId),
      events: log.ingressEvents,
      badNotices: log.authority.badNotices.values(),
      badNoticeConfirms: log.authority.badNoticeConfirms.values(),
    }, subject, { rateAlone })
  }

  // --- Authority ---

  async submitAuthorityFact(
    logId: string,
    fact: SignedFact,
    options?: {
      /** Lockboxes of epochs the fact starts or lists; kept only if the fact settles, and it settles only if they are all kept. */
      readonly lockboxes?: readonly GroupLockbox[]
      /** Entry and statement cursors for an optional authority pull in the same round trip. */
      readonly catchUp?: { readonly entries: string; readonly anchors: string }
    },
  ): Promise<AuthorityFactResult> {
    const result = await this.#run(() => this.#submitAuthorityFact(logId, fact, options))
    const cursor = options?.catchUp
    if (!result.ok || typeof cursor?.entries !== 'string' || typeof cursor.anchors !== 'string') return result
    // Pull through the ordinary reader after the write commits. The pull is an optional shortcut:
    // a failure reading the page cannot undo the write or hide its accepted receipt.
    const authorityPage = await this.pullAfter(logId, AUTHORITY_DOMAIN, cursor.entries, { anchorsAfter: cursor.anchors }).catch(() => undefined)
    return authorityPage === undefined ? result : { ...result, authorityPage }
  }

  #saveAuthorityRoot(log: HostLogState): void {
    log.authorityRoot = bytesToHex(sha256Sync(utf8(encodeLogWire(log.authority.toRecord()))))
    this.#saveAuthority(log)
  }

  /** Store an entry at the next storage position, indexed by fact id and by author time. */
  async #storeEntry(logId: string, entry: StoredLogEntry, maxFutureSkewMs: number): Promise<StoredLogEntry> {
    const seq = await this.#nextSeq()
    const key = EntryKeys.entries(logId, entry.domain) + logTimeKey(seq)
    this.#put(key, entry)
    this.#put(LogStoreKeys.fact(logId, entry.domain, entry.factId), key)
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
      // A bounded, complete group only. Never include authority, ciphertext,
      // private domains, or partial groups such as a command without its claim.
      if (announced.publicBatch !== null && (this.signalListener !== null || this.#watchers.size > 0)) {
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
    const {publicFact, encryptedEnvelope, ...stub} = entry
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
      const state = await this.#get<readonly string[]>(LogStoreKeys.contentNames(logId, contentNamer.state(domain)))
      if (state !== null) await this.#nameContent(logId, contentNamer.state(domain), state.filter(root => !roots.has(root)))
    }
    const current = await this.#get<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
    if (current === null) return
    this.#put(EntryKeys.outdatedCheckpoint(logId, domain), 1)
    await this.#dropCheckpoints(logId, domain, current.throughMs)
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
    for (const id of factsNamedIn(hidden.keys(), domain)) {
      const at = hidden.get(domainFactKey(domain, id))!
      if (typeof which === 'number' ? at === which : !which.hidden.has(domainFactKey(domain, id))) byHeight.set(at, [...byHeight.get(at) ?? [], id])
    }
    const logId = log.genesis.logId, spec = genesisRecordOf(log.genesis, domain), again = typeof which === 'number'
    for (const [at, ids] of byHeight) {
      if (at === 0) {
        const from = log.authority.domainLane.get(domain)?.find(s => s.lane === 'settled-sequence')?.from ?? Number.POSITIVE_INFINITY
        const checkpoint = await this.#get<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
        if (checkpoint !== null && checkpoint.throughMs >= from - 1) await this.#forgetEntries(log, domain, ids, { again })
        continue
      }
      const settled = new Set<string>()
      for (const key of (await this.#get<readonly string[]>(EntryKeys.certificateSlot(logId, domain, at))) ?? []) {
        const packed = await this.#get<PackedCertificate>(EntryKeys.certificates(logId, domain) + key)
        if (packed !== null) for (const id of unpackCertificate(logId, domain, packed).batch.ids) settled.add(id)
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
    const cutoff = Math.min(previous.throughMs, this.#now() - retention.minAgeMs)
    if (cutoff < 0) return
    const scan = this.store.iteratePrefix!.bind(this.store)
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
  async #authorityAt(log: Pick<HostLogState, 'genesis'>, time?: number) {
    return evaluateLogAuthority(log.genesis, await this.#authorityFacts(log.genesis.logId), time, true)
  }

  /** The fold behind `log.authority`, rebuilt after an authority fact arrives. */
  async #authorityFold(log: HostLogState): Promise<AuthorityFold> {
    if (log.fold !== null) return log.fold
    const state = await this.#authorityAt(log)
    const times = [...state.snapshots.keys()].sort((a, b) => a - b)
    const registers = times.map(t => state.snapshots.get(t)!)
    log.fold = { times, registers, latestTimeMs: state.latestTimeMs, signers: new Map() }
    if (this.#authorityCache !== null && log.authorityRoot) {
      const cached = this.#authorityCache.entries.get(`${log.genesis.logId}:${log.authorityRoot}`)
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
  #allows(log: HostLogState, principalHex: string, cap: string, resource: string): boolean {
    return canOn(authorityStateOf(authorityGenesisOf(log.genesis), log.authority, log.authorityEval), deviceSubjectOf(principalHex), cap, resourceTarget(log.genesis.logId, resource), this.#now())
  }

  /** `#allows` under the registers in force at an authored time (`#registersAt`). */
  #allowsIn(log: HostLogState, registers: AuthorityRegisters, principalHex: string, cap: string, resource: string): boolean {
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
  static readonly #TRANSFER_CACHE_MAX_BYTES = 16 * 1024 * 1024

  #transferCacheGet(key: string): { readonly body: Uint8Array; readonly plainByteLength: number; readonly links: readonly string[] } | undefined {
    const hit = this.#transferCache.get(key)
    if (hit === undefined) return undefined
    this.#transferCache.delete(key)
    this.#transferCache.set(key, hit)
    return hit
  }

  #transferCacheSet(key: string, entry: { readonly body: Uint8Array; readonly plainByteLength: number; readonly links: readonly string[] }): void {
    const size = entry.body.byteLength + 128 + entry.links.length * 64
    if (size > LogService.#TRANSFER_CACHE_MAX_BYTES / 2) return
    const existing = this.#transferCache.get(key)
    if (existing !== undefined) {
      this.#transferCacheBytes -= existing.body.byteLength + 128 + existing.links.length * 64
      this.#transferCache.delete(key)
    }
    while (this.#transferCacheBytes + size > LogService.#TRANSFER_CACHE_MAX_BYTES && this.#transferCache.size > 0) {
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

  async #entryPage(logId: string, domain: string, cursor: string, limit: number, committedOnly = false): Promise<{ entries: StoredLogEntry[]; more: boolean; next: string }> {
    const entries: StoredLogEntry[] = []
    let size = 0
    const full = (bytes: number) => entries.length >= limit || (entries.length > 0 && size + bytes > LOG_BATCH_BYTES)
    let seqCursor = cursor
    const time = TIME_CURSOR.exec(cursor)
    if (time !== null) {
      const prefix = EntryKeys.byTime(logId, domain)
      const after = prefix + time[2]!
      let last = time[2]!
      const rows: BytesStoreEntry[] = []
      for await (const row of this.store.iteratePrefix!(prefix, { after, limit: limit + 2 })) {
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
          if (full(bytes)) return { entries, more: true, next: `t${time[1]}.${last}` }
          entries.push(entry)
          size += bytes
          last = key.slice(prefix.length)
        }
      }
      seqCursor = `s${time[1]}`
    } else if (cursor !== '' && !SEQ_CURSOR.test(cursor)) {
      throw new Error('PULL_CURSOR_INVALID')
    }
    const prefix = EntryKeys.entries(logId, domain)
    const after = prefix + seqCursor.slice(1)
    let next = seqCursor
    for await (const row of this.store.iteratePrefix!(prefix, { after, limit: limit - entries.length + 1 })) {
      if (row.key <= after) continue // A BytesStore may ignore the range hint.
      if (full(row.value.length)) return { entries, more: true, next }
      entries.push(decodeRecord<StoredLogEntry>(row.value))
      size += row.value.length
      next = `s${row.key.slice(prefix.length)}`
    }
    return { entries, more: false, next }
  }

  /**
   * Whether the log seals author times: in a domain sealed under `group`, or in any domain when no
   * group is named (lockbox lookups say who is in a group, whichever domain uses it). The domains'
   * privacy as the service's registers hold it now; per-domain rotation refines this (step 9).
   */
  #hidesMetadata(log: HostLogState, group?: string): boolean {
    for (const d of log.genesis.domains) {
      if (group !== undefined && domainLabel(d) !== group) continue
      if (domainPrivacyAt(log.authority, d.domain, Number.MAX_SAFE_INTEGER)?.authorTime === 'sealed') return true
    }
    return false
  }

  /** How far ahead of this clock a domain's facts may be dated (the policy's, or the default's with no policy). */
  #maxFutureSkewMs(genesis: DomainLogGenesis, domain: string): number {
    return finalityOf(genesisRegistersOf(genesis), domain)?.maxFutureSkewMs ?? DEFAULT_SETTLEMENT.maxFutureSkewMs
  }

  async #submitAuthorityFact(
    logId: string,
    fact: SignedFact,
    options?: { readonly lockboxes?: readonly GroupLockbox[] },
  ): Promise<AuthorityFactResult> {
    const log = await this.#getLog(logId)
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
    await prepareAuthorityHooks({ facts: [fact], registers: prior })
    const res = applyAuthorityFact(genesis, prior, evaluateAuthority(genesis, prior), fact, authorTime)
    if (!res.ok) return res
    // Chunk-aware host ingress coalescing for idempotent `import` / `track_activate` relays (§5.6).
    if (fact.parts.length === 1 && fact.parts[0]?.kind === 'assertion') {
      const decoded = partToAssertion(fact.parts[0])
      const authorHex = bytesToHex(fact.author)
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
            epochWakeups: 0,
            authorityRoot: log.authorityRoot,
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
            epochWakeups: 0,
            authorityRoot: log.authorityRoot,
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
    const checked = await this.#checkLockboxes(log, registers, options?.lockboxes ?? [])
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
    this.#saveAuthorityRoot(log)
    await this.#negentropy(logId,AUTHORITY_DOMAIN).insert({timestamp:entry.authorTime,id:entry.factId})
    for (const lb of checked.fresh) this.#putLockbox(log, lb)
    if (log.authority.withdrawn.size > before.withdrawn.size || log.authority.hidden.size > before.hidden.size) for (const { domain } of log.genesis.domains) {
      await this.#forgetEntries(log, domain, [...factsNamedIn(log.authority.withdrawn, domain)].filter(id => !before.withdrawn.has(domainFactKey(domain, id))), { withdrawn: true })
      await this.#forgetHidden(log, domain, before)
    }
    let wakeups = 0
    for (const [group, g] of log.authority.groups) {
      const prior = before.groups.get(group)?.currentEpoch ?? 0
      if (g.currentEpoch > prior && prior > 0) wakeups += await this.#emitEpochRotation(log, group, g.currentEpoch)
    }
    this.#authorityChanges.push([logId, { before, after: log.authority, factId, authorTimeMs: authorTime }])
    return { ok: true, entry, authorityRoot: log.authorityRoot, factId, epochWakeups: wakeups }
  }

  async #emitEpochRotation(log: HostLogState, group: string, newEpoch: number): Promise<number> {
    let emitted = 0
    for (const sub of log.subscriptions.values()) {
      if (sub.group !== group) continue
      await this.#enqueueNotice(sub.subscriberHex, {
        layer: 1,
        kind: 'epoch_rotation',
        logId: log.genesis.logId,
        group,
        atMs: this.#now(),
        newEpoch,
      })
      emitted += 1
    }
    return emitted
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
    })
    return { issuerHex: this.identity.publicKeyHex, issuedAtMs: params.issuedAtMs, expiresAtMs, signatureHex, ...(groups.length > 0 ? { groups } : {}) }
  }

  /**
   * RTT #2 for brand-new devices: the device's signed `join` fact, carrying an issuer attestation,
   * is checked by the authority fold at the authority clock (§1.1, §11.2). What the device then
   * holds comes from the page's grants (to its account, `@signed-in`, its org groups), never from the device.
   */
  selfAdmit(
    logId: string,
    params: {
      readonly joinFact: SignedFact
      readonly lockboxes?: readonly GroupLockbox[]
    },
  ): Promise<
    | { readonly ok: true; readonly entry: StoredLogEntry; readonly lockboxes: readonly GroupLockbox[] }
    | { readonly ok: false; readonly reason: string }
  > {
    return this.#run(async () => {
      const deviceHex = bytesToHex(params.joinFact.author)
      const res = await this.#submitAuthorityFact(logId, params.joinFact, params.lockboxes ? { lockboxes: params.lockboxes } : undefined)
      if (!res.ok) return { ok: false as const, reason: res.code }
      const log = await this.#getLog(logId)
      return { ok: true, entry: res.entry, lockboxes: await this.#lockboxesFor(log, deviceHex) }
    })
  }

  /**
   * Serve genesis, eligible checkpoints, each readable domain's first page of entries (after the
   * device's cursor, else past the checkpoint's cut) and of anchor statements, and, for authenticated
   * members, their epoch lockboxes.
   */
  boot(request: BootRequest): Promise<BootResponse> {
    const authProof = request.authProof
    // Verify ML-DSA-65 boot proof signature outside the write queue (pure CPU, no mutable state).
    if (authProof !== undefined && !verifyBootAuthProof(request.logId, authProof)) {
      return Promise.reject(new Error('BOOT_AUTH_PROOF_INVALID'))
    }
    return (async () => {
      let log: HostLogState
      let authenticated = false
      let principalHex: string | null = null
      let seqNow: number

      if (authProof === undefined) {
        // Unauthenticated public boot is strictly read-only: await committed writes and read concurrently.
        await this.#awaitCommitted()
        const cached = this.#logs.get(request.logId)
        log = cached !== undefined && !cached.deleted ? cached : await this.#run(() => this.#getLog(request.logId))
        seqNow = this.#seq ?? (await this.#getCommitted<number>(LogStoreKeys.seq)) ?? 0
      } else {
        // Authenticated boot only needs the write queue for the atomic single-use nonce check/record.
        const auth = await this.#run(async () => {
          const loaded = await this.#getLog(request.logId)
          // A boot proof is single-use and fresh: a captured one cannot be replayed
          const nonceKey = `boot:${request.logId}:${bytesToHex(authProof.principal)}:${authProof.nonce}`
          const fresh = await this.#checkFresh(nonceKey, authProof.issuedAtMs, true)
          if (fresh !== null) throw new Error(`BOOT_AUTH_PROOF_${fresh}`)
          this.#useNonce(nonceKey, authProof.issuedAtMs, true)
          const candidateHex = bytesToHex(authProof.principal)
          if (this.#isSuspended(loaded, candidateHex)) throw new Error('PRINCIPAL_SUSPENDED')
          const canRead = this.#allows(loaded, candidateHex, 'read', request.logId)
          const seq = this.#seq ?? (await this.#get<number>(LogStoreKeys.seq)) ?? 0
          return { log: loaded, authenticated: canRead, principalHex: canRead ? candidateHex : null, seqNow: seq }
        })
        log = auth.log
        authenticated = auth.authenticated
        principalHex = auth.principalHex
        seqNow = auth.seqNow
      }

      const prefetch = this.#prefetch?.(request.logId)
      const groupEpochs: Record<string, { readonly currentEpoch: number; readonly minWriteEpoch: number }> = {}
      for (const [gName, gState] of log.authority.groups.entries()) {
        groupEpochs[gName] = { currentEpoch: gState.currentEpoch, minWriteEpoch: gState.minWriteEpoch }
      }

      const bestCheckpoints: Record<string, LogCheckpoint | null> = {}
      const deltaEntries: Record<string, readonly StoredLogEntry[]> = {}
      const cursors: Record<string, string> = {}
      const anchorCursors: Record<string, string> = {}
      const anchors: Record<string, readonly AnchorStatement[]> = {}
      const logId = request.logId
      const completePages: Record<string, NonNullable<BootResponse['completePages']>[string]> = {}
      const bootPages: Record<string, NonNullable<BootResponse['bootPages']>[string]> = {}
      const visibleSpecs = logRecordsOf(log.genesis).filter(spec => domainLabel(spec) === 'public' || authenticated)
      const [domainResults, lockboxes] = await readTogether(
        Promise.all(visibleSpecs.map(async spec => {
          const domain = spec.domain
          const cp = request.checkpoints === false || log.authority.approvalScope === 'every'
            ? null : await this.#getCommitted<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
          const signerHex = cp ? bytesToHex(cp.claim.signer) : ''
          // Every domain's checkpoint, the authority's included, was claimed by a signer anchoring it
          // then and at publication (`publishCheckpoint`); a reader checks an authority checkpoint's
          // registers against the history in the background (`LogSession.authorityCheckpointChecked`)
          const cpTrusted = cp !== null && (!request.trustedClaimers || request.trustedClaimers.has(signerHex))
          const best = cpTrusted ? cp : null
          // A device that holds a cursor goes on from it; one starting from a checkpoint gets the entries
          // dated past its cut, then everything stored since this answer; any other replays from the start
          const known = request.cursors?.[domain]
          const cursor = known ?? (best !== null ? `t${logTimeKey(seqNow)}.${logTimeKey(best.throughMs)}-~` : '')
          // Read independent indexes together from committed storage without holding the write queue.
          // A checkpoint starts from its own signer heads, never the beginning of each chain.
          const skipAnchors = known === undefined && best !== null
          const [page, statements] = await readTogether(
            this.#entryPage(logId, domain, cursor, BOOT_DELTA_ENTRIES, true),
            skipAnchors || this.#policiesOf(log, domain).length === 0
              ? Promise.resolve({ anchors: [], more: false, next: '' })
              : this.#anchorPage(logId, domain, '', PULL_PAGE_ENTRIES, anchorsFromOf(request.anchorsFrom?.[domain])),
          )
          return { domain, best, known, skipAnchors, page, statements }
        })),
        principalHex ? this.#lockboxesForCommitted(log, principalHex) : Promise.resolve([]),
      )
      for (const { domain, best, known, skipAnchors, page, statements } of domainResults) {
        bestCheckpoints[domain] = best
        deltaEntries[domain] = page.entries
        cursors[domain] = page.next
        if (skipAnchors) continue
        anchors[domain] = statements.anchors
        anchorCursors[domain] = statements.next
        // Completeness belongs to a domain. A partial sibling must not force another
        // authority read, or another pull of a complete application history.
        if (known === undefined && best === null && request.anchorsFrom?.[domain] === undefined) {
          const more = page.more || statements.more
          bootPages[domain] = { next: page.next, nextAnchors: statements.next, entries: page.entries.length, anchors: statements.anchors.length, more }
          if (!more) {
            completePages[domain] = { next: page.next, nextAnchors: statements.next, entries: page.entries.length, anchors: statements.anchors.length }
          }
        }
      }
      return {
        authenticated, principalHex, genesis: log.genesis,
        completePages, bootPages,
        bestCheckpoints, deltaEntries, cursors, anchorCursors, anchors, nowMs: this.#now(), groupEpochs, ...(prefetch ? { prefetch } : {}),
        lockboxes,
      }
    })()
  }

  async #lockboxesFor(log: HostLogState, principalHex: string): Promise<GroupLockbox[]> {
    return (await this.#scan(LogStoreKeys.recipientLockboxes(log.genesis.logId, principalHex))).map(e => decodeRecord<GroupLockbox>(e.value))
  }

  async #lockboxesForCommitted(log: HostLogState, principalHex: string): Promise<GroupLockbox[]> {
    const out: GroupLockbox[] = []
    if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
    for await (const e of this.store.iteratePrefix(LogStoreKeys.recipientLockboxes(log.genesis.logId, principalHex))) {
      out.push(decodeRecord<GroupLockbox>(e.value))
    }
    return out
  }

  // --- Entries ---

  /**
   * Sequence a public fact or encrypted fact envelope into a domain.
   * Enforces:
   *  - minWriteEpoch ingress gating (`EPOCH_ROTATION_REQUIRED`),
   *  - Datalog tumbling ingress rate windows (`INGRESS_RATE_LIMITED`),
   *  - ML-DSA-65 signature / OuterNoticeHeader verification,
   *  - Layer-1 & Layer-2 notice delivery (respecting Hardened Metadata & bad_notice revocations).
   */
  submitEntry(
    logId: string,
    params: {
      readonly domain: string
      readonly publicFact?: SignedFact
      readonly encryptedEnvelope?: EncryptedFactEnvelope
    },
  ): Promise<SubmitEntryResult> {
    return this.submitEntries(logId, { domain: params.domain, items: [params] }).then(r => r[0]!)
  }

  /** Store up to `SUBMIT_BATCH_ENTRIES` facts of one domain; a result per item. */
  submitEntries(
    logId: string,
    params: {
      readonly domain: string
      readonly items: readonly { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope }[]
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
    items: readonly { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope }[],
    inlineNodes?: ReadonlyMap<string, Uint8Array>,
  ): Promise<SubmitEntryResult[]> {
    this.#touched.add(logId)
    const log = this.#logs.get(logId) ?? (await this.#load(logId))
    if (!log || log.deleted) return items.map(() => ({ ok: false, code: 'UNKNOWN_LOG', reason: `Log ${logId} not found` }))
    const spec = log.genesis.domains.find(d => d.domain === domain)
    if (!spec || domain === AUTHORITY_DOMAIN) return items.map(() => ({ ok: false, code: 'UNKNOWN_DOMAIN', reason: `Domain ${domain} not found` }))
    if (items.length > SUBMIT_BATCH_ENTRIES) throw new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`)
    const batch = new Map<string, PendingEntry>()
    const nowMs = this.#now()
    if (log.authorityEvalFor !== log.authority) {
      log.authorityEval = evaluateAuthority(authorityGenesisOf(log.genesis), log.authority)
      log.authorityEvalFor = log.authority
    }
    const evaluations = new Map<number, AuthorityRegisters>()
    const admitted: (SubmitEntryResult | PendingEntry)[] = []
    for (const item of items) admitted.push(await this.#admitEntry(log, logId, spec, { domain, ...item }, batch, evaluations))
    const pending = [...batch.values()]
    if (pending.length === 0) return admitted as SubmitEntryResult[]
    if (inlineNodes !== undefined && inlineNodes.size > 0) {
      const announced = this.#announce(logId)
      const map = announced.inlineNodes ??= new Map<string, Uint8Array>()
      for (const [h, b] of inlineNodes) map.set(h, b)
    }
    const skew = this.#maxFutureSkewMs(log.genesis, domain)
    const entries: StoredLogEntry[] = []
    for (const p of pending) {
      entries.push(await this.#storeEntry(logId, { domain, label: p.label, factId: p.factId, authorTime: p.authorTime,
        ...(p.publicFact ? { publicFact: p.publicFact } : {}), ...(p.encryptedEnvelope ? { encryptedEnvelope: p.encryptedEnvelope } : {}) }, skew))
    }
    for (const [i, entry] of entries.entries()) {
      await this.#negentropy(logId, domain).insert({timestamp:entry.authorTime, id:entry.factId})
      await this.#dispatchNoticesForEntry(log, entry, pending[i]!.outerNoticeHeader, pending[i]!.senderHex, nowMs)
    }
    return admitted.map(a => 'pendingIndex' in a ? { ok: true, entry: entries[a.pendingIndex]! } : a)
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
    const authorHex = bytesToHex(fact.author)
    const account = credentialOf(fact)?.accountId
    const admittedSince = !isJoined(registers, authorHex) && isJoined(log.authority, authorHex) &&
      !log.authority.banned.has(authorHex) && (account === undefined || !log.authority.banned.has(accountBanSubject(account)))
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
      const senderHex = bytesToHex(fact.author)
      for (const intentId of claimIntentIds) {
        const prior = await this.#stored(log.genesis.logId, domain, intentId)
        if (prior?.publicFact === undefined || bytesToHex(prior.publicFact.author) !== senderHex) return undefined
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
    for await (const row of this.store.iteratePrefix!(prefix, { after: prefix + from, before: prefix + to })) {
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
        return { ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: who === 'log' ? 'guests' : who, bucket: BigInt(bucket), expiredTuples: 0 }
      }
    }
    for (const [who] of counted) w.counts.set(who, (w.counts.get(who) ?? 0) + 1)
    return null
  }

  /** Check one fact for a batch: a refusal, an entry already sequenced, or one to sequence now. */
  async #admitEntry(
    log: HostLogState,
    logId: string,
    spec: DomainRecord,
    params: {
      readonly domain: string
      readonly publicFact?: SignedFact
      readonly encryptedEnvelope?: EncryptedFactEnvelope
    },
    batch: Map<string, PendingEntry>,
    evaluations: Map<number, AuthorityRegisters>,
  ): Promise<SubmitEntryResult | PendingEntry> {

    let factId: string
    let authorTime: number
    let senderHex: string
    let label: FactLabel
    let outerNoticeHeader: OuterNoticeHeader | undefined
    let hiddenPseudonym: string | null = null

    if (params.publicFact !== undefined) {
      const refusal = familyAdmission(params.publicFact, log.genesis)
      if (refusal !== null) return { ok: false, code: refusal.code, reason: refusal.reason }
      if (!verifySignedFact(params.publicFact)) {
        return { ok: false, code: 'INVALID_SIGNATURE', reason: 'SignedFact ML-DSA-65 verification failed' }
      }
      label = params.publicFact.label
      factId = computeFactId(params.publicFact)
      authorTime = params.publicFact.authorTime ?? 0
      senderHex = bytesToHex(params.publicFact.author)
      outerNoticeHeader = params.publicFact.outerNoticeHeader
    } else if (params.encryptedEnvelope !== undefined) {
      const env = params.encryptedEnvelope
      if (!targetMatchesLog(env.target, log.genesis)) {
        return { ok: false, code: 'UNAUTHORIZED', reason: 'EncryptedFactEnvelope target does not match this log' }
      }
      label = env.label
      const epochs = log.authority.groups.get(env.label)
      if (epochs === undefined || !epochs.commitments.has(env.epoch)) {
        return { ok: false, code: 'UNAUTHORIZED', reason: `Group ${env.label} has no epoch ${env.epoch} on the log` }
      }
      const minWriteEpoch = epochs.minWriteEpoch
      // Min-write-epoch ingress gating: reject writes encrypted under exposed pre-rotation epochs!
      if (env.epoch < minWriteEpoch) {
        // Unless it is the very envelope this log stored before the rotation (its id is the hash of
        // these bytes): a retry whose first answer was lost settles, and is not sealed and stored again
        if (env.outerNoticeHeader === undefined) {
          const held = await this.#stored(logId, params.domain, bytesToHex(sha256Sync(encodeKernelCbor(env))))
          if (held !== null) return { ok: true, entry: held }
        }
        return {
          ok: false,
          code: 'EPOCH_ROTATION_REQUIRED',
          group: env.label,
          minWriteEpoch,
          receivedEpoch: env.epoch,
        }
      }
      // The sender is whoever signed the outer payload: a named author, or one of the epoch's listed
      // pseudonyms (a member who chose to hide). Claimed authors are never trusted.
      const listed = epochs.pseudonyms.get(env.epoch)
      const outer = verifyEnvelopeOuter(env, key => listed?.has(pseudonymHash(key)) === true)
      if (!outer.ok) {
        return { ok: false, code: 'INVALID_SIGNATURE', reason: outer.reason }
      }
      if (outer.author === null) hiddenPseudonym = pseudonymHash(env.mailboxKey!)
      if (env.content !== undefined) {
        try { validateDeclaredContent(env.content) } catch {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'ENVELOPE_CONTENT_INVALID: content ids are 1 to MAX_FACT_CONTENT ascending 64-hex digests' }
        }
      }
      if (env.outerNoticeHeader !== undefined) {
        if (!verifyOuterNoticeHeader(env.outerNoticeHeader)) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader signature invalid' }
        }
        if (outer.author === null || !equalBytes(env.outerNoticeHeader.signer, outer.author)) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader is not signed by the envelope author' }
        }
        if (env.outerNoticeHeader.epoch !== env.epoch) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader epoch does not match envelope epoch' }
        }
        if (env.outerNoticeHeader.group !== env.label) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader group does not match envelope label' }
        }
        outerNoticeHeader = env.outerNoticeHeader
        factId = env.outerNoticeHeader.factHash
      } else {
        factId = bytesToHex(sha256Sync(encodeKernelCbor(env)))
      }
      authorTime = env.authorTime ?? 0
      senderHex = outer.author !== null ? bytesToHex(outer.author) : 'anonymous'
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
      const registers = await this.#registersAt(log, judgedAt, evaluations)
      const stateOf = () => authorityStateOf(authorityGenesisOf(log.genesis), registers, registers === log.authority ? log.authorityEval : undefined)
      if (epochReaderExpired(stateOf, registers, env.label, env.epoch, judgedAt)) {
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
      const authorHex = bytesToHex(imported.author)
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

    // Datalog tumbling ingress rate window (`FUEL_AND_NOTIFICATIONS_RULES`, §5.1). A hidden sender is
    // rated as its epoch pseudonym, under the same per-member limit, without the service learning who it is.
    if (log.genesis.ingressRateLimit !== undefined) {
      const windowMs = log.genesis.ingressRateLimit.windowMs ?? DEFAULT_INGRESS_WINDOW_MS
      const bucket = Math.floor(nowMs / windowMs)
      // Only the current window counts; earlier events are dropped, so the record stays bounded
      log.ingressEvents = log.ingressEvents.filter(e => Math.floor(e.time / windowMs) === bucket)
      const rated = hiddenPseudonym !== null ? `pseudonym:${hiddenPseudonym}` : senderHex
      const rateEval = this.#evaluateNotificationsAndRateDatalog(log, label, nowMs, rated, hiddenPseudonym !== null)
      if (!rateEval.contains('rate_allowed', [vString(rated), vInt(BigInt(bucket))])) {
        this.#put(LogStoreKeys.ingress(logId), log.ingressEvents)
        return {
          ok: false,
          code: 'INGRESS_RATE_LIMITED',
          principalHex: rated,
          bucket: BigInt(bucket),
          expiredTuples: rateEval.gcStats.expiredTuples,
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
      senderHex,
      outerNoticeHeader,
      ...(params.publicFact !== undefined ? { publicFact: params.publicFact } : {}),
      ...(params.encryptedEnvelope !== undefined ? { encryptedEnvelope: params.encryptedEnvelope } : {}),
    }
    // A signed-in guest's accepted fact lets it use signals for its sign-in's window
    if (guest?.account != null) {
      const signedIn = signedInGuestOf(params.publicFact!)
      if (signedIn !== null) {
        const key = EntryKeys.signedInGuest(logId, senderHex)
        const held = await this.#get<SignedInGuest>(key)
        const next = laterSignedInGuest(held, signedIn)
        if (next !== held) this.#put(key, next)
      }
    }
    batch.set(factId, pendingEntry)
    return pendingEntry
  }

  getLatestCheckpoint(logId: string, domain: string): Promise<BootCheckpoint | null> {
    return this.#run(async () => {
      await this.#getLog(logId)
      return this.#get<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
    })
  }

  /**
   * Keep a checkpoint of a domain's final state through `throughMs`, signed by an owner or admin as
   * of that time and now. The service cannot tell whether the cut is final: readers trust a
   * checkpoint by its signer (`BootRequest.trustedClaimers`) and check it against their own anchors.
   */
  publishCheckpoint(
    logId: string,
    params: PublishedCheckpoint,
  ): Promise<BootCheckpoint> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const bundle = params.bundle
      if (bundle !== undefined) {
        const roots: unknown = bundle.roots
        const refs: unknown = bundle.refs
        if (!Array.isArray(roots) || !Array.isArray(refs) || roots.length === 0 || roots.length > 256 || refs.length !== roots.length
          || roots.some(r => typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r)) || JSON.stringify(refs).length > 256 * 1024) {
          throw new Error('CHECKPOINT_BUNDLE_INVALID')
        }
        for (const r of roots as string[]) {
          if (((await this.#get<ContentMark>(LogStoreKeys.content(logId, r)))?.[0] ?? 0) === ContentState.NONE) throw new Error('CHECKPOINT_BUNDLE_UNKNOWN: put the bundle as content first')
        }
      }
      const content: unknown = params.content
      if (!Array.isArray(content) || content.length > MAX_CHECKPOINT_CONTENT || content.some(r => typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r))) throw new Error('CHECKPOINT_CONTENT_INVALID')
      const claim = params.claim
      const validDomain = params.domain === AUTHORITY_DOMAIN || log.genesis.domains.some(d => d.domain === params.domain)
      if (!validDomain || !verifyCheckpointClaim(claim) || claim.domain !== params.domain
        || claim.logId !== logId || claim.stateRoot !== params.stateRoot || claim.throughMs !== params.throughMs
        || claim.throughMs > this.#now() + this.#maxFutureSkewMs(log.genesis, params.domain)) throw new Error('CHECKPOINT_CLAIM_INVALID')
      const signer = bytesToHex(claim.signer)
      const at = await this.#authorityAt(log, claim.throughMs)
      // Its signer anchors the domain both where the checkpoint stands and now
      const genesis = authorityGenesisOf(log.genesis)
      const target = params.domain === AUTHORITY_DOMAIN ? PAGE : `domain:${params.domain}`
      if (!capable(genesis, at.registers, signer, 'anchor', target, claim.throughMs) || !capable(genesis, log.authority, signer, 'anchor', target, this.#now())) {
        throw new Error('CHECKPOINT_CLAIM_UNAUTHORIZED')
      }
      const cp: LogCheckpoint = { throughMs: claim.throughMs, stateRoot: claim.stateRoot, claim, ...(bundle ? { bundle } : {}) }
      const key = EntryKeys.checkpoint(logId, params.domain)
      const prev = await this.#get<LogCheckpoint>(key)
      if (bundle !== undefined) await this.#nameContent(logId, contentNamer.checkpoint(params.domain, cp.throughMs), bundle.roots)
      if (!prev || cp.throughMs >= prev.throughMs) {
        this.#put(key, cp)
        await this.#nameContent(logId, contentNamer.state(params.domain), params.content)
        await this.#forgetHidden(log, params.domain, 0)
        const outdated = EntryKeys.outdatedCheckpoint(logId, params.domain)
        if ((await this.#get<number>(outdated)) !== null) {
          this.#del(outdated)
          await this.#dropCheckpoints(logId, params.domain, cp.throughMs)
        }
        if (params.domain !== AUTHORITY_DOMAIN && prev && cp.throughMs > prev.throughMs) await this.#pruneBehindCheckpoint(log,params.domain,prev)
      }
      return cp
    })
  }

  /** Check a read of `domain`: public, or a signed `pull` request by a reader of the log. */
  async #checkDomainRead(log: HostLogState, domain: string, reader: SignedHostRequest<{ readonly domain: string }> | undefined): Promise<DomainRecord> {
    const spec = logRecordsOf(log.genesis).find(d => d.domain === domain)
    if (!spec) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
    if (domainLabel(spec) !== 'public' || reader !== undefined) {
      if (reader === undefined || reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
      const checked = await this.#checkRequest(log, reader, 'pull', 'read')
      if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
    }
    return spec
  }

  /**
   * A page of a domain's entries after `cursor` ('' from the start; `next` of the last page or of
   * `boot`), with the anchor statements held after `anchorsAfter`. Cursors are the service's own:
   * they page, they order nothing.
   */
  async #pullAfterPage(
    logId: string,
    domain: string,
    cursor: string,
    options: {
      readonly anchorsAfter?: string
      readonly anchorsFrom?: readonly (readonly [string, number])[]
      readonly limit?: number
    } | undefined,
    committedOnly: boolean,
  ): Promise<PullAfterResponse> {
    if (typeof cursor !== 'string') throw new Error('PULL_CURSOR_INVALID')
    const limit = Math.max(1, Math.min(PULL_PAGE_ENTRIES, Math.floor(options?.limit ?? PULL_PAGE_ENTRIES)))
    const from = anchorsFromOf(options?.anchorsFrom)
    const [page, anchors] = await readTogether(
      this.#entryPage(logId, domain, cursor, limit, committedOnly),
      this.#anchorPage(logId, domain, options?.anchorsAfter ?? '', limit, from),
    )
    return { entries: page.entries, anchors: anchors.anchors, more: page.more || anchors.more, next: page.next, nextAnchors: anchors.next }
  }

  pullAfter(
    logId: string,
    domain: string,
    cursor: string,
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
      /** The statement cursor (`nextAnchors` of the last page); '' or absent from the first. */
      readonly anchorsAfter?: string
      /**
       * Per signer (`[SHA-256 of its key, hex, seq]`), the first statement wanted: a device that
       * started the domain from a checkpoint reads each chain from the head it named, never what
       * came before (docs/FINALITY.md "Statements from a checkpoint").
       */
      readonly anchorsFrom?: readonly (readonly [string, number])[]
      readonly limit?: number
    },
  ): Promise<PullAfterResponse> {
    if (options?.reader === undefined) {
      return (async () => {
        await this.#awaitCommitted()
        let log = this.#logs.get(logId)
        if (log === undefined || log.deleted) log = await this.#run(() => this.#getLog(logId))
        await this.#checkDomainRead(log, domain, undefined)
        return this.#pullAfterPage(logId, domain, cursor, options, true)
      })()
    }
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      await this.#checkDomainRead(log, domain, options?.reader)
      return this.#pullAfterPage(logId, domain, cursor, options, false)
    })
  }

  // --- Anchors (docs/FINALITY.md): statements by the log's settlement signers, stored and relayed ---

  /** Statements after `cursor`, leaving out those before the seq `from` names for their signer (never sent, the cursor passes them). */
  async #anchorPage(logId: string, domain: string, cursor: string, limit: number, from?: ReadonlyMap<string, number>): Promise<{ anchors: AnchorStatement[]; more: boolean; next: string }> {
    if (cursor !== '' && !ANCHOR_CURSOR.test(cursor)) throw new Error('ANCHOR_CURSOR_INVALID')
    const prefix = EntryKeys.anchors(logId, domain)
    const after = prefix + cursor
    const anchors: AnchorStatement[] = []
    const ids = new Map<string, string>()
    let size = 0, next = cursor
    for await (const row of this.store.iteratePrefix!(prefix, { after, ...(!from?.size ? { limit: limit + 1 } : {}) })) {
      if (row.key <= after) continue
      if (anchors.length >= limit || (anchors.length > 0 && size + row.value.length > LOG_BATCH_BYTES)) return { anchors, more: true, next }
      const s = decodeRecord<AnchorStatement>(row.value)
      next = row.key.slice(prefix.length)
      if (from !== undefined && from.size > 0) {
        let id = ids.get(s.signer)
        if (id === undefined) ids.set(s.signer, id = bytesToHex(sha256Sync(hexToBytes(s.signer))))
        if (s.seq < (from.get(id) ?? 0)) continue
      }
      anchors.push(s)
      size += row.value.length
    }
    return { anchors, more: false, next }
  }

  /**
   * Anchor statements held for a domain after `cursor`, in the order this service took them (any
   * order is fine: replicas chain each signer's statements themselves).
   */
  anchorsAfter(
    logId: string,
    domain: string,
    cursor: string,
    options?: {
      readonly limit?: number
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
    },
  ): Promise<{ readonly anchors: readonly AnchorStatement[]; readonly next: string; readonly more: boolean }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      await this.#checkDomainRead(log, domain, options?.reader)
      const limit = Math.max(1, Math.min(PULL_PAGE_ENTRIES, Math.floor(options?.limit ?? PULL_PAGE_ENTRIES)))
      return this.#anchorPage(logId, domain, cursor, limit)
    })
  }

  /**
   * Keep and relay anchor statements (from any signer, relayed by anyone): each must verify, name
   * this log and a domain with a settlement policy, be signed by a key that policy names or by a
   * holder of one of its roles at some authority state, and not be dated beyond the policy's
   * future skew. Statements already held count as accepted. Two different statements at one chain
   * position are both kept (equivocation evidence); a third is refused.
   */
  putAnchors(
    logId: string,
    statements: readonly AnchorStatement[],
  ): Promise<{ readonly accepted: number; readonly rejected: readonly { readonly index: number; readonly reason: string }[] }> {
    return this.#run(async () => {
      if (!Array.isArray(statements) || statements.length > PUT_ANCHORS_BATCH) throw new Error(`ANCHORS_BATCH_INVALID: at most ${PUT_ANCHORS_BATCH} statements`)
      const log = await this.#getLog(logId)
      let accepted = 0
      const rejected: { index: number; reason: string }[] = []
      for (const [index, s] of (statements as readonly AnchorStatement[]).entries()) {
        const reason = await this.#putAnchor(log, s, false)
        if (reason === null) accepted += 1
        else rejected.push({ index, reason })
      }
      return { accepted, rejected }
    })
  }

  /** Keep one statement; why not, or null when kept or already held. `own`: this service signed it. */
  async #putAnchor(log: HostLogState, s: AnchorStatement, own: boolean): Promise<string | null> {
    const logId = log.genesis.logId
    if (!own && !verifyAnchorStatement(s)) return 'ANCHOR_INVALID'
    if (s.logId !== logId) return 'ANCHOR_WRONG_LOG'
    if (s.domain !== AUTHORITY_DOMAIN && !log.genesis.domains.some(d => d.domain === s.domain)) return 'ANCHOR_UNKNOWN_DOMAIN'
    const policies = this.#policiesOf(log, s.domain)
    if (policies.length === 0) return 'ANCHOR_NO_POLICY'
    if (s.atMs > this.#now() + Math.max(...policies.map(p => p.maxFutureSkewMs))) return 'ANCHOR_FROM_FUTURE'
    if (!own) {
      let known = false
      for (const policy of policies) if (await this.#maySign(log, policy, s.signer)) { known = true; break }
      if (!known) return 'ANCHOR_SIGNER_UNKNOWN'
    }
    const hashKey = EntryKeys.anchorHash(logId, s.domain, anchorStatementHash(s))
    if ((await this.#getBytes(hashKey)) !== null) return null
    const slotKey = EntryKeys.anchorSlot(logId, s.domain, s.signer, s.seq)
    const held = (await this.#get<number>(slotKey)) ?? 0
    if (held >= 2) return 'ANCHOR_SLOT_FULL'
    const v: AnchorStatement = { v: 1, logId: s.logId, domain: s.domain, signer: s.signer, seq: s.seq, prev: s.prev, atMs: s.atMs, covers: s.covers, signature: s.signature }
    this.#put(EntryKeys.anchors(logId, s.domain) + logTimeKey(await this.#nextSeq()), v)
    this.#put(hashKey, 1)
    this.#put(slotKey, held + 1)
    this.#appended.add(logId)
    this.#announce(logId).statements = true
    // One of this service's own statements it does not remember signing (its store was lost and
    // restored): its chain goes on after it, never again at a position it used
    if (!own && s.signer === this.identity.publicKeyHex) await this.#adoptOwnStatement(logId, s)
    return null
  }

  // --- Certificates of the `settled-sequence` lane (docs/SOVEREIGN_DOMAINS.md §3): stored and relayed ---

  /**
   * Keep and relay certificates of `domain`'s batches, given by anyone: each must be valid by the
   * domain's own verifier under a binding the authority states, and not be dated past that binding's
   * future skew. Two different batches at one height are both kept (evidence); a third is refused.
   * `accepted` counts those kept or held already.
   */
  putCertificates(logId: string, domain: string, certificates: readonly PackedCertificate[]): Promise<{ readonly accepted: number; readonly rejected: readonly { readonly index: number; readonly reason: string }[] }> {
    return this.#run(async () => {
      if (!Array.isArray(certificates) || certificates.length > PUT_CERTIFICATES_BATCH) throw new Error(`CERTIFICATES_BATCH_INVALID: at most ${PUT_CERTIFICATES_BATCH} certificates`)
      const log = await this.#getLog(logId)
      const segments = this.#laneSegmentsOf(log, domain)
      let accepted = 0
      const rejected: { index: number; reason: string }[] = []
      for (const [index, packed] of (certificates as readonly PackedCertificate[]).entries()) {
        const reason = await this.#putCertificate(log, domain, segments, packed)
        if (reason === null) accepted += 1
        else rejected.push({ index, reason })
      }
      return { accepted, rejected }
    })
  }

  #laneSegmentsOf(log: HostLogState, domain: string): readonly LaneSegment[] {
    if (domain === AUTHORITY_DOMAIN || !log.genesis.domains.some(d => d.domain === domain)) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
    const segments = laneSegments(log.authority.domainLane.get(domain) ?? [], log.authority.domainFinality.get(domain) ?? [])
    if (!segments.some(s => s.lane === 'settled-sequence')) throw new Error(`DOMAIN_LANE_AUTHORED: ${domain} settles no batches`)
    return segments
  }

  async #putCertificate(log: HostLogState, domain: string, segments: readonly LaneSegment[], packed: PackedCertificate): Promise<string | null> {
    const { logId } = log.genesis
    let c: SequenceCertificate
    try { c = unpackCertificate(logId, domain, packed) } catch { return 'CERTIFICATE_INVALID' }
    const prefix = EntryKeys.certificates(logId, domain)
    const at = `${logTimeKey(c.batch.height)}-`
    const key = prefix + at + sequenceBatchDigest(logId, domain, c.batch)
    if ((await this.#getBytes(key)) !== null) return null
    const lanes = new SessionLanes({ logId, onReady: () => undefined, loadBody: ref => this.#verifierBody(ref) })
    const bindings = lanes.bindings(segments, (name, position) => registryAt(log.authority, name, Math.max(position, GENESIS_POSITION)))
    const skew = Math.max(0, ...bindings.map(b => b.policy.maxFutureSkewMs))
    if (c.batch.atMs > this.#now() + skew) return 'CERTIFICATE_FROM_FUTURE'
    // The verifier alone says whose certificate it is: the service holds no rule of its own
    if ((await lanes.runtime.take(c, bindings)) !== 'added') return 'CERTIFICATE_UNVERIFIED'
    const slot = EntryKeys.certificateSlot(logId, domain, c.batch.height)
    const others = (await this.#get<readonly string[]>(slot)) ?? []
    if (others.length >= 2) return 'CERTIFICATE_HEIGHT_FULL'
    this.#put(slot, [...others, key.slice(prefix.length)])
    this.#put(key, packCertificate(c))
    const tip = EntryKeys.certificateTip(logId, domain)
    if (c.batch.height > ((await this.#get<number>(tip)) ?? 0)) this.#put(tip, c.batch.height)
    if (others.length === 1) for (const k of [...others, key.slice(prefix.length)]) this.#put(EntryKeys.contested(logId, domain) + k, 1)
    this.#appended.add(logId)
    this.#announce(logId).statements = true
    await this.#forgetHidden(log, domain, c.batch.height)
    return null
  }

  async #verifierBody(ref: string): Promise<Uint8Array> {
    const bytes = await readBlobDag(this.#cas, parseCasRef(ref), 'public', { maxBytes: MAX_VERIFIER_BODY_BYTES }).catch(() => null)
    if (bytes === null) throw new Error(`FINALITY_PROGRAM_UNAVAILABLE: ${ref}`)
    return bytes
  }

  /**
   * `domain`'s certificates above `height`, by height, with those that contradict one another. A
   * height is all a reader names: it goes on from its own chain, with any service holding the log.
   */
  certificatesAfter(
    logId: string,
    domain: string,
    height: number,
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
    },
  ): Promise<CertificatePage> {
    return this.#run(async () => {
      if (!Number.isSafeInteger(height) || height < 0) throw new Error('CERTIFICATE_HEIGHT_INVALID')
      const log = await this.#getLog(logId)
      await this.#checkDomainRead(log, domain, options?.reader)
      const prefix = EntryKeys.certificates(logId, domain)
      const certificates: PackedCertificate[] = [], evidence: PackedCertificate[] = []
      let size = 0, more = false
      for await (const row of this.store.iteratePrefix!(prefix, { after: `${prefix}${logTimeKey(height)}-~`, limit: PULL_PAGE_ENTRIES + 1 })) {
        if (certificates.length >= PULL_PAGE_ENTRIES || (certificates.length > 0 && size + row.value.length > LOG_BATCH_BYTES)) { more = true; break }
        certificates.push(decodeRecord<PackedCertificate>(row.value))
        size += row.value.length
      }
      const contested = EntryKeys.contested(logId, domain)
      for await (const row of this.store.iteratePrefix!(contested, { limit: MAX_EVIDENCE_CERTIFICATES })) {
        const held = await this.#get<PackedCertificate>(prefix + row.key.slice(contested.length))
        if (held) evidence.push(held)
      }
      const last = await this.#get<number>(EntryKeys.certificateTip(logId, domain))
      return { certificates, evidence, more, height: last ?? 0 }
    })
  }

  /** Move this service's chain head for `s.domain` past `s`, its own statement, unless it is already past it. */
  async #adoptOwnStatement(logId: string, s: AnchorStatement): Promise<void> {
    const dutyKey = EntryKeys.duty(logId, s.domain)
    const duty = (await this.#get<AnchorDuty>(dutyKey)) ?? NO_DUTY
    if (s.seq < duty.seq) return
    this.#put(dutyKey, { ...duty, seq: s.seq + 1, prev: anchorStatementHash(s), lastAtMs: Math.max(duty.lastAtMs ?? s.atMs, s.atMs) } satisfies AnchorDuty)
  }

  /**
   * The anchor policies of every binding `domain` ever had, latest first. Not the latest alone: the
   * signers a rotation replaces still seal what lies before it, and replicas may refuse the
   * rotation itself as late, which this service does not judge.
   */
  #policiesOf(log: HostLogState, domain: string): readonly ResolvedSettlement[] {
    return (log.authority.domainFinality.get(domain) ?? []).flatMap(b => resolveSettlement(b.verifier.policy) ?? []).reverse()
  }

  /** The policy this service signs `domain`'s statements under: the latest that names its key, if any does. */
  #dutyPolicy(log: HostLogState, domain: string): ResolvedSettlement | null {
    return this.#policiesOf(log, domain).find(p => p.keys.includes(this.identity.publicKeyHex)) ?? null
  }

  /**
   * Whether `signer` may sign a domain's statements under `policy`: a key it names, or a holder of
   * one of its roles at some authority state of the log (replicas decide for which times it counts).
   */
  async #maySign(log: HostLogState, policy: ResolvedSettlement, signer: string): Promise<boolean> {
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

  /** Whether this service's key signs any of the log's domains. */
  #signsFor(log: HostLogState): boolean {
    return [AUTHORITY_DOMAIN, ...log.genesis.domains.map(d => d.domain)].some(d => this.#dutyPolicy(log, d) !== null)
  }

  /** Run the anchoring duty of a log this service signs for, after `delayMs` (an earlier run wins). */
  #scheduleAnchor(logId: string, delayMs: number): void {
    if (!this.#autoAnchor) return
    const log = this.#logs.get(logId)
    if (log === undefined || log.deleted || !this.#signsFor(log)) return
    this.#wakeAnchor(logId, delayMs)
  }

  /** What an earlier service on this store still owed is signed when due, with no write and nobody opening the log. */
  #resumeAnchors(): Promise<void> {
    return this.#run(async () => {
      for (const row of await this.#scan(EntryKeys.owed)) this.#wakeAnchor(row.key.slice(EntryKeys.owed.length), decodeRecord<number>(row.value) - this.#now())
    })
  }

  #wakeAnchor(logId: string, delayMs: number): void {
    const at = this.#now() + Math.max(0, delayMs)
    const pending = this.#anchorTimers.get(logId)
    if (pending !== undefined && pending.at <= at) return
    if (pending !== undefined) clearTimeout(pending.timer)
    const timer = setTimeout(() => {
      this.#anchorTimers.delete(logId)
      void this.anchor(logId).catch(() => undefined)
    }, Math.min(Math.max(0, delayMs), 0x7fffffff)) // the longest a timer takes; the run then sets the next
    ;(timer as { unref?: () => void }).unref?.()
    this.#anchorTimers.set(logId, { at, timer })
  }

  /**
   * This service's duty as a settlement signer (only for domains whose policy names its key): list
   * the entries it holds and has not listed, at most once per `intervalMs` and only when something
   * changed, and sign one closing statement `slackMs` after the last entry it listed. A domain with
   * no writes of its own is sealed past those of the others, also while they go on. Entries dated
   * ahead of its clock wait until due. Runs by itself after writes unless `autoAnchor` is off; given
   * no log, it runs for every log loaded. Returns the statements it signed; `nextAnchorAt` then says
   * when to run it again.
   */
  anchor(logId?: string): Promise<readonly AnchorStatement[]> {
    return this.#run(async () => {
      const signed: AnchorStatement[] = []
      const logs = logId !== undefined ? [logId] : [...this.#logs.keys()]
      for (const id of logs) {
        const log = await this.#getLog(id)
        let nextAt: number | null = null
        const owes = (at: number | null) => { if (at !== null) nextAt = nextAt === null ? at : Math.min(nextAt, at) }
        const domains = this.#anchoredDomains(log)
        // How far back a write can still wait to be sealed past
        const longestMs = Math.max(0, ...domains.map(d => Math.max(d.windowMs, d.signs?.slackMs ?? 0)))
        for (const { domain, signs } of domains) {
          if (signs === null) owes(await this.#watchDomain(log, domain, longestMs))
          else owes(await this.#anchorDomain(log, domain, signs, longestMs, signed))
        }
        // Every domain it signs is sealed past the writes of all: an application domain's cut is
        // bounded by the authority domain's, which may be quiet
        owes(await this.#sealDomains(log, domains, longestMs, signed))
        // Kept with the log: a host may build a service for one call
        if ((await this.#get<number>(EntryKeys.nextAnchor(id))) !== nextAt) {
          if (nextAt === null) this.#del(EntryKeys.nextAnchor(id)); else this.#put(EntryKeys.nextAnchor(id), nextAt)
        }
        if (nextAt !== null) {
          const delay = nextAt - this.#now()
          queueMicrotask(() => this.#scheduleAnchor(id, delay))
        }
      }
      return signed
    })
  }

  /**
   * When the last `anchor` run of `logId` found the next statement due (service clock), or null: nothing
   * is owed until a write. For a host that turned `autoAnchor` off and wakes itself.
   */
  nextAnchorAt(logId: string): Promise<number | null> {
    return this.#run(() => this.#get<number>(EntryKeys.nextAnchor(logId)))
  }

  /** The log's domains whose writes this service's statements must seal: none when it signs for no domain. */
  #anchoredDomains(log: HostLogState): readonly AnchoredDomain[] {
    const domains = [AUTHORITY_DOMAIN, ...log.genesis.domains.map(d => d.domain)].flatMap((domain): AnchoredDomain[] => {
      const signs = this.#dutyPolicy(log, domain)
      // A batch settles a fact only once the authority is final past it: a lane's fact asks for that at once
      if (isSequencePolicy(domainFinalityAt(log.authority, domain, Number.MAX_SAFE_INTEGER)?.policy)) return [{ domain, windowMs: 0, signs }]
      const policies = this.#policiesOf(log, domain)
      return policies.length === 0 ? [] : [{ domain, windowMs: Math.max(...policies.map(p => p.slackMs)), signs }]
    })
    return domains.some(d => d.signs !== null) ? domains : []
  }

  /** Mark the writes of a domain others sign, or that settles in batches: the authority's cut bounds its cut too. */
  async #watchDomain(log: HostLogState, domain: string, longestMs: number): Promise<number | null> {
    const now = this.#now(), key = EntryKeys.duty(log.genesis.logId, domain), prefix = EntryKeys.entries(log.genesis.logId, domain)
    const duty = (await this.#get<AnchorDuty>(key)) ?? NO_DUTY
    let cursor = duty.cursor
    const times: number[] = [], deferred: AnchorCover[] = [], after = prefix + cursor.slice(1)
    // As with its own (`#anchorDomain`), an entry dated ahead waits, so it holds back no other
    const reach = (c: AnchorCover) => { if (c[1] !== null && c[1] > now) deferred.push(c); else times.push(c[1] ?? now) }
    duty.deferred.forEach(reach)
    // The first run on a log that others had written to for long takes it in parts, one per call
    let read = 0, more = false
    for await (const row of this.store.iteratePrefix!(prefix, { after })) {
      if (row.key <= after) continue
      if (++read > WATCH_RUN_ENTRIES) { more = true; break }
      const entry = decodeRecord<StoredLogEntry>(row.value)
      reach([entry.factId, shownAuthorTime(entry)])
      cursor = `s${row.key.slice(prefix.length)}`
    }
    if (cursor !== duty.cursor || times.length > 0) this.#put(key, { ...duty, cursor, deferred, marks: markWrites(duty.marks ?? [], times, longestMs, now) } satisfies AnchorDuty)
    return more ? now : deferred.length === 0 ? null : deferred.reduce((at, c) => Math.min(at, c[1]!), Infinity)
  }

  /**
   * Seal every domain this service signs past each marked write, once the window of the write's domain
   * and the signed domain's own have passed: a cut follows `slackMs` behind its signer's statement, so a
   * statement made when only a shorter window had passed would leave it before the write. A domain gets
   * no second statement within its `intervalMs`: the seal waits, and the statement that then lists new
   * writes serves for both. Returns when the next is owed (null: nothing is).
   */
  async #sealDomains(log: HostLogState, domains: readonly AnchoredDomain[], longestMs: number, signed: AnchorStatement[]): Promise<number | null> {
    const logId = log.genesis.logId
    const now = this.#now()
    const held: (AnchoredDomain & { readonly duty: AnchorDuty; readonly marks: readonly number[] })[] = []
    for (const d of domains) {
      const duty = (await this.#get<AnchorDuty>(EntryKeys.duty(logId, d.domain))) ?? NO_DUTY
      held.push({ ...d, duty, marks: duty.marks ?? [] })
    }
    let nextAt: number | null = null
    const signedBy: { readonly lastAtMs: number | null; readonly slackMs: number }[] = [], next = new Map<string, AnchorDuty>()
    for (const { domain, signs, duty } of held) {
      if (signs === null) continue
      const { slackMs, intervalMs } = signs
      let { lastAtMs } = duty, sealThrough = Number.NEGATIVE_INFINITY, sealAt = Infinity
      for (const other of held) for (const t of other.marks) {
        const at = t + Math.max(slackMs, other.windowMs)
        if (at <= now) sealThrough = Math.max(sealThrough, t + slackMs)
        else sealAt = Math.min(sealAt, at)
      }
      if (Number.isFinite(sealThrough) && (lastAtMs === null || lastAtMs < sealThrough)) {
        // Too soon after its last statement: the next one, which lists what is new, seals too
        if (lastAtMs !== null && now < lastAtMs + intervalMs) sealAt = now
        else {
          const atMs = Math.max(now, lastAtMs ?? 0)
          const statement = signAnchorStatement(this.identity, { logId, domain, seq: duty.seq, prev: duty.prev, atMs, covers: [] })
          const reason = await this.#putAnchor(log, statement, true)
          if (reason !== null) throw new Error(`ANCHOR_SELF_REJECTED: ${reason}`)
          signed.push(statement)
          lastAtMs = atMs
          next.set(domain, { ...duty, seq: duty.seq + 1, prev: anchorStatementHash(statement), lastAtMs })
        }
      }
      if (Number.isFinite(sealAt)) nextAt = Math.min(nextAt ?? Infinity, lastAtMs === null ? sealAt : Math.max(sealAt, lastAtMs + intervalMs))
      signedBy.push({ lastAtMs, slackMs })
    }
    for (const { domain, duty, marks } of held) {
      // A mark every window has passed goes once every domain this service signs is sealed past it
      const open = marks.filter(t => t + longestMs > now || signedBy.some(d => d.lastAtMs === null || d.lastAtMs < t + d.slackMs))
      const kept = next.get(domain) ?? duty
      if (kept !== duty || open.length !== marks.length) this.#put(EntryKeys.duty(logId, domain), { ...kept, marks: open } satisfies AnchorDuty)
    }
    return nextAt
  }

  /** Sign what this service owes for one domain now; when it next owes something (null: nothing pending). */
  async #anchorDomain(log: HostLogState, domain: string, policy: ResolvedSettlement, longestMs: number, signed: AnchorStatement[]): Promise<number | null> {
    const logId = log.genesis.logId
    const now = this.#now()
    const dutyKey = EntryKeys.duty(logId, domain)
    const duty = (await this.#get<AnchorDuty>(dutyKey)) ?? NO_DUTY
    const nextFree = duty.lastAtMs === null ? now : duty.lastAtMs + policy.intervalMs
    const covers: AnchorCover[] = []
    const deferred: AnchorCover[] = []
    for (const c of duty.deferred) (c[1] !== null && c[1] > now ? deferred : covers).push(c)
    let cursor = duty.cursor
    const prefix = EntryKeys.entries(logId, domain)
    const after = prefix + cursor.slice(1)
    let pendingNew = false
    for await (const row of this.store.iteratePrefix!(prefix, { after })) {
      if (row.key <= after) continue
      if (now < nextFree) { pendingNew = true; break }
      const entry = decodeRecord<StoredLogEntry>(row.value)
      const shown = shownAuthorTime(entry)
      const cover: AnchorCover = [entry.factId, shown]
      if (shown !== null && shown > now) deferred.push(cover)
      else covers.push(cover)
      cursor = `s${row.key.slice(prefix.length)}`
      if (covers.length >= ANCHOR_RUN_ENTRIES) { pendingNew = true; break }
    }
    // When this signer next owes a statement, from `from` on (null: nothing pending)
    const nextDue = (from: number, more: boolean, closeAt: number | null, held: readonly AnchorCover[]): number | null => {
      const wants = [...(more ? [from] : []), ...(closeAt !== null ? [Math.max(from, closeAt)] : []),
        ...held.flatMap(c => c[1] === null ? [] : [Math.max(from, c[1])])]
      return wants.length === 0 ? null : Math.min(...wants)
    }
    // Too soon after its last statement: nothing changes until `nextFree`
    if (now < nextFree) return nextDue(nextFree, pendingNew || covers.length > 0, duty.closeAtMs, duty.deferred)
    const closing = duty.closeAtMs !== null && now >= duty.closeAtMs
    if (covers.length === 0 && !closing) {
      if (cursor !== duty.cursor) this.#put(dutyKey, { ...duty, cursor, deferred } satisfies AnchorDuty)
      return nextDue(nextFree, pendingNew, duty.closeAtMs, deferred)
    }
    const atMs = Math.max(now, duty.lastAtMs ?? 0)
    let { seq, prev } = duty
    let closeAtMs = duty.closeAtMs
    for (const c of covers) closeAtMs = Math.max(closeAtMs ?? 0, (c[1] ?? atMs) + policy.slackMs)
    const chunks: AnchorCover[][] = []
    const unique = [...new Map(covers.map(c => [c[0], c])).values()]
    for (let i = 0; i < unique.length; i += MAX_ANCHOR_COVERS) chunks.push(unique.slice(i, i + MAX_ANCHOR_COVERS))
    if (chunks.length === 0) chunks.push([])
    for (const chunk of chunks) {
      const statement = signAnchorStatement(this.identity, { logId, domain, seq, prev, atMs, covers: chunk })
      const reason = await this.#putAnchor(log, statement, true)
      if (reason !== null) throw new Error(`ANCHOR_SELF_REJECTED: ${reason}`)
      signed.push(statement)
      prev = anchorStatementHash(statement)
      seq += 1
    }
    const marks = markWrites(duty.marks ?? [], covers.map(c => c[1] ?? atMs), longestMs, now)
    if (closeAtMs !== null && closeAtMs <= atMs) closeAtMs = null
    this.#put(dutyKey, { seq, prev, lastAtMs: atMs, cursor, deferred, closeAtMs, marks } satisfies AnchorDuty)
    return nextDue(atMs + policy.intervalMs, pendingNew, closeAtMs, deferred)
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
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
    },
  ): Promise<{
    readonly nextMessage: NegentropyMessage | null
    readonly haveIds: readonly string[]
    readonly needIds: readonly string[]
  }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const dom = logRecordsOf(log.genesis).find(d=>d.domain===domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      if (domainLabel(dom) !== 'public' || options?.reader !== undefined) {
        if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
        const checked = await this.#checkRequest(log, options.reader, 'pull', 'read')
        if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      }
      return this.#negentropy(logId, domain).reconcile(incoming)
    })
  }

  getEntriesByFactIds(
    logId: string,
    domain: string,
    factIds: readonly string[],
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
    },
  ): Promise<readonly StoredLogEntry[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const dom = logRecordsOf(log.genesis).find(d=>d.domain===domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      if (domainLabel(dom) !== 'public' || options?.reader !== undefined) {
        if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
        const checked = await this.#checkRequest(log, options.reader, 'pull', 'read')
        if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      }
      const out: StoredLogEntry[] = []
      for (const id of factIds) {
        const e = await this.#stored(logId, domain, id)
        if (e !== null) out.push(e)
      }
      return out
    })
  }

  // --- Notifications & Subscriptions (§9) ---

  /**
   * Subscribe the request's signer to notices of one group. A reader of the log may subscribe to
   * its groups; anyone may follow a published export (`export:<view>`), which is public.
   *
   * With `device` (a device's own id for this log, `deviceSubscriptionId`), the subscription is
   * that device's for the group: subscribing again (a reopen) replaces it instead of adding one,
   * and keeps what is queued for it. Without one, each request makes a new subscription.
   */
  registerSubscription(
    request: SignedHostRequest<{
      readonly group: string
      readonly opaqueTags: readonly string[]
      readonly layer1Wakeups?: boolean
      readonly device?: string
    }>,
  ): Promise<NoticeSubscription> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const isExport = request.body.group.startsWith('export:')
      if (isExport) {
        const viewName = request.body.group.slice('export:'.length)
        if (viewName.length === 0 || viewName.length > 128 || !/^[a-zA-Z0-9._:-]+$/u.test(viewName)) {
          throw new Error('SUBSCRIPTION_EXPORT_INVALID')
        }
      }
      const device = (request.body as { readonly device?: unknown }).device
      if (device !== undefined && (typeof device !== 'string' || !DEVICE_ID.test(device))) throw new Error('SUBSCRIPTION_DEVICE_INVALID')
      const checked = await this.#checkRequest(log, request, 'subscribe', isExport ? null : 'read')
      if (!checked.ok) throw new Error(checked.reason)
      // From the single-use request, so it stays unique when the log moves to another service; a
      // device's own is a function of who, which log, which group and which device
      const subscriptionId = device === undefined
        ? `sub-${bytesToHex(sha256Sync(utf8(`${checked.signerHex}:${request.nonce}`))).slice(0, 32)}`
        : deviceSubscriptionId(checked.signerHex, request.logId, request.body.group, device)
      let existingForSubscriber = 0
      for (const s of log.subscriptions.values()) {
        if (s.subscriberHex === checked.signerHex && s.subscriptionId !== subscriptionId) existingForSubscriber += 1
      }
      if (existingForSubscriber >= 64) {
        throw new Error('SUBSCRIPTION_LIMIT_EXCEEDED')
      }
      const hardened = this.#hidesMetadata(log, request.body.group)
      const sub: NoticeSubscription = {
        subscriptionId,
        logId: request.logId,
        subscriberHex: checked.signerHex,
        group: request.body.group,
        opaqueTags: hardened || isExport ? [] : [...new Set(request.body.opaqueTags)].sort(),
        layer1Wakeups: request.body.layer1Wakeups ?? true,
      }
      log.subscriptions.set(sub.subscriptionId, sub)
      this.#put(LogStoreKeys.subscription(request.logId, sub.subscriptionId), sub)
      return sub
    })
  }

  /** Replace a subscription's tags; only its subscriber may. */
  updateSubscriptionTags(
    request: SignedHostRequest<{ readonly subscriptionId: string; readonly opaqueTags: readonly string[] }>,
  ): Promise<void> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const checked = await this.#checkRequest(log, request, 'update_subscription', null)
      if (!checked.ok) throw new Error(checked.reason)
      const { subscriptionId, opaqueTags } = request.body
      const existing = log.subscriptions.get(subscriptionId)
      if (!existing) throw new Error(`SUBSCRIPTION_NOT_FOUND:${subscriptionId}`)
      if (existing.subscriberHex !== checked.signerHex) throw new Error('SUBSCRIPTION_NOT_YOURS')
      const hardened = this.#hidesMetadata(log, existing.group)
      const updated = { ...existing, opaqueTags: hardened ? [] : [...new Set(opaqueTags)].sort() }
      log.subscriptions.set(subscriptionId, updated)
      this.#put(LogStoreKeys.subscription(request.logId, subscriptionId), updated)
    })
  }

  /**
   * End a subscription; only its subscriber may. No later notice is queued for it, and it no longer
   * counts toward the subscriber's limit. Notices queued before stay until delivered. An id the log
   * does not hold (never registered, or already ended) is no change: `removed: false`, so a retried
   * request answers alike.
   */
  unregisterSubscription(request: SignedHostRequest<{ readonly subscriptionId: string }>): Promise<{ readonly removed: boolean }> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const checked = await this.#checkRequest(log, request, 'unsubscribe', null)
      if (!checked.ok) throw new Error(checked.reason)
      const subscriptionId = (request.body as { subscriptionId?: unknown } | null)?.subscriptionId
      if (typeof subscriptionId !== 'string') throw new Error('REQUEST_MISMATCH')
      const existing = log.subscriptions.get(subscriptionId)
      if (!existing) return { removed: false }
      if (existing.subscriberHex !== checked.signerHex) throw new Error('SUBSCRIPTION_NOT_YOURS')
      log.subscriptions.delete(subscriptionId)
      this.#del(LogStoreKeys.subscription(request.logId, subscriptionId))
      return { removed: true }
    })
  }

  async #enqueueNotice(subscriberHex: string, notice: DeliveredNotice): Promise<void> {
    this.#put(LogStoreKeys.notice(subscriberHex, notice.logId, await this.#nextSeq()), notice)
  }

  async #dispatchNoticesForEntry(
    log: HostLogState,
    entry: StoredLogEntry,
    outerNoticeHeader: OuterNoticeHeader | undefined,
    senderHex: string,
    nowMs: number,
  ): Promise<void> {
    const hardened = domainPrivacyAt(log.authority, entry.domain, entry.authorTime)?.authorTime === 'sealed'
    const notifyAllowed =
      !hardened &&
      outerNoticeHeader !== undefined &&
      this.#canNotifyAt(log, entry.label, senderHex, nowMs)

    const headerTagSet = notifyAllowed && outerNoticeHeader !== undefined ? new Set(outerNoticeHeader.tags) : null

    for (const sub of log.subscriptions.values()) {
      if (sub.group !== entry.label) continue
      if (sub.subscriberHex === senderHex) continue

      let deliveredLayer2 = false
      if (headerTagSet !== null && outerNoticeHeader !== undefined && sub.opaqueTags.length > 0) {
        const matched = sub.opaqueTags.filter(t => headerTagSet.has(t))
        if (matched.length > 0) {
          await this.#enqueueNotice(sub.subscriberHex, {
            layer: 2,
            kind: 'opaque_tag',
            logId: log.genesis.logId,
            group: entry.label,
            epoch: outerNoticeHeader.epoch,
            factHash: outerNoticeHeader.factHash,
            viewHash: outerNoticeHeader.viewHash,
            senderHex: bytesToHex(outerNoticeHeader.signer),
            matchedTags: matched,
            atMs: nowMs,
          })
          deliveredLayer2 = true
        }
      }

      if (sub.layer1Wakeups && (!deliveredLayer2 || hardened)) {
        await this.#enqueueNotice(sub.subscriberHex, {
          layer: 1,
          kind: 'receipt',
          logId: log.genesis.logId,
          group: entry.label,
          atMs: nowMs,
        })
      }
    }
  }

  /**
   * Hand the request's signer the notices queued for it from one log, each with its `id`. With
   * `consume: false` they stay queued until the signer acknowledges them (`ackNotices`), so a
   * reader that fails part-way loses none; by default they are dropped as they are read.
   */
  deliverNotices(request: SignedHostRequest<{ readonly consume?: boolean }>): Promise<readonly DeliveredNotice[]> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      // An acknowledgement is not a read: it never drains the queue
      if (typeof request.body !== 'object' || request.body === null || 'ids' in request.body) throw new Error('REQUEST_MISMATCH')
      const checked = await this.#checkRequest(log, request, 'deliver_notices', null)
      if (!checked.ok) throw new Error(checked.reason)
      const prefix = LogStoreKeys.notices(checked.signerHex, request.logId)
      const queued = await this.#scan(prefix)
      if (request.body.consume !== false) for (const e of queued) this.#del(e.key)
      return queued.map(e => ({ ...decodeRecord<DeliveredNotice>(e.value), id: e.key.slice(prefix.length) }))
    })
  }

  /** Drop the signer's queued notices of one log with these ids (from `deliverNotices`); returns how many it dropped. */
  ackNotices(request: SignedHostRequest<{ readonly ids: readonly string[] }>): Promise<number> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const ids = (request.body as { ids?: unknown } | null)?.ids
      if (!Array.isArray(ids) || ids.length > 4096 || ids.some(id => typeof id !== 'string' || !/^\d{15}$/u.test(id))) throw new Error('NOTICE_ACK_MALFORMED')
      const checked = await this.#checkRequest(log, request, 'deliver_notices', null)
      if (!checked.ok) throw new Error(checked.reason)
      const keys = (ids as string[]).map(id => `${LogStoreKeys.notices(checked.signerHex, request.logId)}${id}`)
      let dropped = 0
      for (const [i, held] of (await this.#getMany<unknown>(keys)).entries()) {
        if (held === null) continue
        this.#del(keys[i]!)
        dropped += 1
      }
      return dropped
    })
  }

  canNotify(logId: string, group: string, senderHex: string): Promise<boolean> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      return this.#canNotifyAt(log, group, senderHex, this.#now())
    })
  }

  #canNotifyAt(log: HostLogState, group: string, senderHex: string, nowMs: number): boolean {
    const evalRes = this.#evaluateNotificationsAndRateDatalog(log, group, nowMs, senderHex)
    return evalRes.contains('can', [vString(senderHex), vString('notify'), vString(group)])
  }

  /** How many members confirmed a bad notice from `senderHex` in `group`, and whether its notices are revoked. */
  badNoticeStatus(logId: string, group: string, senderHex: string): Promise<{ readonly confirmedCount: number; readonly notifyRevoked: boolean }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const evalRes = this.#evaluateNotificationsAndRateDatalog(log, group, this.#now(), senderHex)
      const confirmed = evalRes
        .query('confirmed_bad_notice')
        .filter(t => t[0]?.kind === 'string' && t[0].value === group && t[1]?.kind === 'string' && t[1].value === senderHex)
      return { confirmedCount: confirmed.length, notifyRevoked: evalRes.contains('notify_revoked', [vString(group), vString(senderHex)]) }
    })
  }

  // --- Cross-Log Exported Lookup Views & Push Delivery (§8.2) ---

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
      const dom = logRecordsOf(log.genesis).find(d=>d.domain===domain)
      if (!dom || domain === AUTHORITY_DOMAIN) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      const keyMode: ProllyKeyMode = request.body.keyMode ?? 'hash-keyed'
      const signed = request.body.cut

      const viewRoot = await this.#exportedViewRoot(this.#views(logId), logId, request.body, keyMode)
      if (signed === null || typeof signed !== 'object' || signed.logId !== logId || signed.domain !== domain || signed.viewName !== viewName || signed.viewRoot !== viewRoot) {
        throw new Error('EXPORT_CUT_INVALID: cut header does not match exported view')
      }
      let verifiedQuorumState: QuorumState | undefined
      if (signed.v === 2 && signed.auth.kind === 'quorum') {
        const latestPrevTime = await this.#get<number>(LogStoreKeys.latestView(logId, viewName))
        const prevView = latestPrevTime !== null ? await this.#get<PublishedExportView>(LogStoreKeys.view(logId, viewName, latestPrevTime)) : null
        const heldQuorum = prevView?.quorumState ?? deriveInitialQuorumFromGenesis(log.genesis, viewName)
        const verified = verifyExportedViewCutQuorum(signed, heldQuorum)
        if (!verified.ok) throw new Error(`EXPORT_CUT_INVALID: ${verified.reason}`)
        verifiedQuorumState = verified.state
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
        cut: signed,
        ...(verifiedQuorumState !== undefined ? { quorumState: verifiedQuorumState } : {}),
      }
      this.#put(key, published)
      this.#put(LogStoreKeys.latestView(logId, viewName), cutTimeMs)
      // Push-deliver notice to all target subscribers listening on `export:<viewName>`
      const exportGroup = `export:${viewName}`
      for (const sub of log.subscriptions.values()) {
        if (sub.group === exportGroup) {
          await this.#enqueueNotice(sub.subscriberHex, { layer: 1, kind: 'receipt', logId, group: exportGroup, atMs: cutTimeMs })
        }
      }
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
   * delegation view, and to follow it. Public, as lookups of the view are.
   */
  readExportedView(
    logId: string,
    viewName: string,
    options: { readonly cutTimeMs?: number; readonly since?: number; readonly after?: Uint8Array; readonly limit?: number } = {},
  ): Promise<ExportedViewPage> {
    return this.#run(async () => {
      await this.#getLog(logId)
      const view = await this.#exportedView(logId, viewName, options.cutTimeMs)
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

  /** A log's genesis: anyone checks it against the log id with `computeGenesisLogId`. */
  genesisOf(logId: string): Promise<DomainLogGenesis> {
    return this.#run(async () => (await this.#getLog(logId)).genesis)
  }

  async #checkRestoreRequest(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }> | undefined, step: RestoreStep): Promise<string> {
    if (request === undefined) throw new Error('RESTORE_UNAUTHORIZED: a signed restore_log request is required')
    if (request.action !== 'restore_log' || request.logId !== logId || request.body?.step !== step) {
      throw new Error('RESTORE_UNAUTHORIZED: REQUEST_MISMATCH')
    }
    if (!verifyHostRequestSignature(request)) throw new Error('RESTORE_UNAUTHORIZED: REQUEST_SIGNATURE_INVALID')
    const signerHex = bytesToHex(request.signer)
    const nonceKey = `restore:${logId}:${signerHex}:${request.nonce}`
    const fresh = await this.#checkFresh(nonceKey, request.issuedAtMs)
    if (fresh !== null) throw new Error(`RESTORE_UNAUTHORIZED: REQUEST_${fresh}`)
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
      const { genesis } = params
      const logId = genesis.logId
      if (genesis.v !== 2 || computeGenesisLogId(genesis) !== logId) throw new Error('GENESIS_INVALID: the log id does not hash the genesis')
      assertGenesisRecords(genesis, AUTHORITY_DOMAIN)
      assertForkBaseBeforeGenesis(genesis)
      await this.#checkRestoreRequest(logId, params.request, 'begin')
      const existing = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (existing !== null) {
        return this.#restoreProgress(existing.genesis)
      }
      const meta = await this.#get<StoredLogMeta>(LogStoreKeys.meta(logId))
      const cached = this.#logs.get(logId)
      if ((meta !== null && !meta.deleted) || (cached !== undefined && !cached.deleted)) {
        throw new Error('LOG_EXISTS: this service holds the log')
      }
      for await (const e of this.store.iteratePrefix!(LogStoreKeys.log(logId))) {
        if (e.key !== LogStoreKeys.meta(logId)) throw new Error('RESTORE_STORE_NOT_EMPTY: records of the log remain here')
      }
      this.#put(LogStoreKeys.restoring(logId), {genesis} satisfies StoredRestore)
      return this.#restoreProgress(genesis)
    })
  }

  /**
   * Verify every presented entry (`validLogEntry`) before staging it at a fresh storage position;
   * repeating a page is idempotent. Anchor statements go back with `putAnchors` once the log opens.
   */
  restoreRecords(logId: string, page: RestorePage, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<RestoreProgress> {
    return this.#run(async () => {
      await this.#checkRestoreRequest(logId,request,'records')
      const staged = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (!staged) throw new Error('RESTORE_NOT_BEGUN')
      const spec = logRecordsOf(staged.genesis).find(d=>d.domain===page.domain)
      if (!spec || page.entries.length > RESTORE_PAGE_ENTRIES) throw new Error('RESTORE_PAGE_INVALID')
      for (const entry of page.entries) {
        if (entry?.domain !== page.domain || !validLogEntry(staged.genesis,spec,entry)) throw new Error('RESTORE_ENTRY_INVALID')
        if (await this.#stored(logId,page.domain,entry.factId)) continue
        await this.#storeEntry(logId, entry, this.#maxFutureSkewMs(staged.genesis, page.domain))
        await this.#negentropy(logId,page.domain).insert({timestamp:entry.authorTime,id:entry.factId})
      }
      return this.#restoreProgress(staged.genesis)
    })
  }

  /**
   * Open the staged log. `anchors` are statements the restoring device holds (at most
   * `PUT_ANCHORS_BATCH`; the rest go to `putAnchors` after): they are kept as the log opens, before
   * this service signs anything for it, so its own chain goes on from its last statement there
   * rather than from position 0 (which replicas would take as equivocation).
   */
  completeRestore(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }>, anchors: readonly AnchorStatement[] = []): Promise<DomainLogGenesis> {
    if (!Array.isArray(anchors) || anchors.length > PUT_ANCHORS_BATCH) return Promise.reject(new Error(`ANCHORS_BATCH_INVALID: at most ${PUT_ANCHORS_BATCH} statements`))
    return this.#run(async () => {
      const staged = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (staged === null) throw new Error('RESTORE_NOT_BEGUN: call beginRestore first')
      const signerHex = await this.#checkRestoreRequest(logId, request, 'complete')
      const { genesis } = staged
      const state = await this.#authorityAt({genesis})
      if (signerHex !== genesis.creatorPublicKeyHex && !capable(authorityGenesisOf(genesis), state.registers, signerHex, 'govern', PAGE, this.#now())) {
        throw new Error('RESTORE_UNAUTHORIZED: only the creator or an admin of the restored log opens it')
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
      this.#put(LogStoreKeys.meta(logId),{genesis,deleted:false} satisfies StoredLogMeta)
      this.#put(LogStoreKeys.auth(logId),{root: bytesToHex(sha256Sync(utf8(encodeLogWire(state.registers.toRecord()))))})
      this.#putRegisterRows(logId,null,state.registers)
      this.#logs.delete(logId)
      this.#del(LogStoreKeys.restoring(logId))
      this.#appended.add(logId)
      const restored = this.#announce(logId)
      restored.entries = null
      restored.sealed = null
      const log = await this.#getLog(logId)
      // The guest facts the limits count, indexed again (log-guest-quota.ts)
      for (const spec of genesis.domains) {
        if (domainLabel(spec) !== 'public') continue
        const domain = spec.domain
        for (const row of await this.#scan(EntryKeys.entries(logId, domain))) {
          const fact = decodeRecord<StoredLogEntry>(row.value).publicFact
          if (fact === undefined) continue
          const id = computeFactId(fact)
          const item = await this.#guestQuotaItemAt(log, id, fact)
          if (item !== null) this.#put(EntryKeys.guests(logId) + logTimeKey(item.t) + '-' + id, { id, domain, t: item.t, key: item.key, account: item.account, bytes: item.bytes } satisfies HeldGuestFact)
          // And the sign-ins the restored guest facts carried (signals)
          const signedIn = item?.account != null ? signedInGuestOf(fact) : null
          if (signedIn !== null) {
            const key = EntryKeys.signedInGuest(logId, bytesToHex(fact.author))
            this.#put(key, laterSignedInGuest(await this.#get<SignedInGuest>(key), signedIn))
          }
        }
      }
      for (const statement of anchors as readonly AnchorStatement[]) await this.#putAnchor(log, statement, false)
      return genesis
    })
  }

  /**
   * Drop a staged restore, a batch of records per call: call again until it answers `done`. Asked
   * by this service or by an admin as the staged authority says.
   */
  abortRestore(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<{ readonly done: boolean }> {
    return this.#run(async () => {
      const staged = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (staged === null) throw new Error('RESTORE_NOT_BEGUN: no restore of this log is staged')
      const signerHex = await this.#checkRestoreRequest(logId, request, 'abort')
      if (signerHex !== this.identity.publicKeyHex) {
        const state = await this.#authorityAt(staged)
        if (signerHex !== staged.genesis.creatorPublicKeyHex && !capable(authorityGenesisOf(staged.genesis), state.registers, signerHex, 'govern', PAGE, this.#now())) {
          throw new Error('RESTORE_UNAUTHORIZED')
        }
      }
      let removed = 0
      for await (const e of this.store.iteratePrefix!(LogStoreKeys.log(logId))) {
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
          if (!elsewhere) { this.#del(`cas/pub/${hash}`); deleted++ }
        }
      }
      level = next
    }
    if (deleted > 0) this.#contentGone()
    return deleted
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
      if (holder === logId) mine.push(hash)
      else if (decodeRecord<ContentMark>(value)[0] !== ContentState.NONE) others.add(hash)
    }
    for (const hash of mine) {
      this.#del(LogStoreKeys.content(logId, hash))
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
      this.#del(EntryKeys.nextAnchor(logId))
      log.deleted = true
      this.#saveMeta(log)
      for (const key of await this.#keys('notice/')) {
        if (key.split('/')[2] === logId) this.#del(key)
      }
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
          if ((marks[i]?.[0] ?? 0) >= ContentState.WHOLE) completeRoots.add(checkLocal[i]!)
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
          if (held >= ContentState.WHOLE) {
            return { hash, status: 'complete' as const }
          }
          if (held === ContentState.NONE) {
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
        const rawStates = await readBytesMany(this.store, keys)
        for (let j = 0; j < remainingIndices.length; j++) {
          const raw = rawStates[j] ?? null
          if (raw !== null && decodeRecord<ContentMark>(raw)[0] >= ContentState.WHOLE) isHeld[remainingIndices[j]!] = true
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
  async #canUseSignals(log: HostLogState, principalHex: string, action: 'signal' | 'signal_poll'): Promise<boolean> {
    if (this.#isSuspended(log, principalHex)) return false
    if (this.#allows(log, principalHex, 'read', log.genesis.logId)) return true
    if (domainLabel(logSignalDomain(log.genesis)) !== 'public') return false
    // A ban comes before any guest rule, `@anyone` included
    if (isBannedSigner(log.authority, principalHex)) return false
    if (action === 'signal_poll') return true
    const held = await this.#get<SignedInGuest>(EntryKeys.signedInGuest(log.genesis.logId, principalHex))
    return guestMaySignal(log.authority, principalHex, held, this.#now())
  }

  /** A signed request to the relay: fresh, not replayed (nonces kept in memory only), and the signer may use signals. */
  async #checkSignalRequest(request: SignedHostRequest, action: 'signal_poll'): Promise<{ readonly signerHex: string; readonly ring: SignalRing }> {
    if (request === null || typeof request !== 'object' || request.action !== action) throw new Error('SIGNAL_REQUEST_INVALID')
    const log = await this.#getLog(request.logId)
    if (request.logId !== log.genesis.logId || !verifyHostRequestSignature(request)) throw new Error('SIGNAL_REQUEST_INVALID')
    if (!Number.isFinite(request.issuedAtMs) || Math.abs(this.#now() - request.issuedAtMs) > REQUEST_FRESHNESS_MS) throw new Error('SIGNAL_REQUEST_STALE')
    const signerHex = bytesToHex(request.signer)
    if (!await this.#canUseSignals(log, signerHex, action)) throw new Error('SIGNAL_UNAUTHORIZED')
    const ring = this.#ring(request.logId)
    const nonceKey = `${signerHex}:${request.nonce}`
    if (ring.nonces.has(nonceKey)) throw new Error('SIGNAL_REQUEST_REPLAYED')
    ring.nonces.set(nonceKey, request.issuedAtMs)
    return { signerHex, ring }
  }

  /**
   * Relay a signed signal frame (`log-signal-frame.ts`) to the log's other readers (or to one,
   * `to`: its key id when this log's authority lists it, else its whole key). The frame authenticates the request: it is signed by its author (named by key id when
   * the log's authority lists it: `SIGNAL_AUTHOR_UNKNOWN` when it does not) and bound to this log,
   * its topic, its recipient, a per-session sequence and its issue time, so the sender signs once
   * rather than a frame and a request around it. Replays inside the freshness window are refused.
   */
  async relaySignalFrame(logId: string, frame: Uint8Array, to: string | null = null): Promise<{ readonly ring: string; readonly seq: number }> {
    const { author, recipient, topic, ring } = await this.#run(async () => {
      const log = await this.#getLog(logId)
      if (isPresenceTick(frame)) return this.#checkPresenceTick(log, frame, to)
      let f: LogSignalFrame
      // An author named by key id is resolved against this log's authority; an id it does not list is refused
      try { f = verifyLogSignalFrame(frame, log.genesis.logId, keyId => log.authority.devices.get(`pid:${keyId}`) ?? null) } catch (error) {
        throw new Error(error instanceof LogSignalAuthorUnknownError ? 'SIGNAL_AUTHOR_UNKNOWN' : 'SIGNAL_REQUEST_INVALID', { cause: error })
      }
      // Read on this service's clock as a member reads it (`signalClockOffset`): a sender whose clock
      // is off by up to the request freshness is relayed, an old frame is not
      const offset = signalClockOffset(f, this.#now())
      if (offset === null) throw new Error('SIGNAL_REQUEST_STALE')
      if (to !== null && (typeof to !== 'string' || !/^[0-9a-f]{64,4000}$/u.test(to))) throw new Error('SIGNAL_RECIPIENT_INVALID')
      // A recipient by key id (64 hex) is one this log's authority lists; else it is a whole key
      const recipient = to === null || to.length !== 64 ? to : log.authority.devices.get(`pid:${to}`) ?? null
      if (to !== null && recipient === null) throw new Error('SIGNAL_RECIPIENT_INVALID')
      // An addressed frame goes to the one it names; a group frame may be handed to any one member
      if (f.to !== null && (recipient === null || f.to !== signalRecipientDigest(recipient))) throw new Error('SIGNAL_RECIPIENT_INVALID')
      if (!await this.#canUseSignals(log, f.author, 'signal')) throw new Error('SIGNAL_UNAUTHORIZED')
      const ring = this.#ring(logId)
      const replayKey = `frame:${f.id}`
      if (ring.nonces.has(replayKey)) throw new Error('SIGNAL_REQUEST_REPLAYED')
      ring.nonces.set(replayKey, f.issuedAtMs)
      // A presence frame that anchors a hash chain: its ticks are checked against it from now on
      if (f.chain !== undefined) {
        if (ring.chains.size >= SIGNAL_CHAINS_MAX) ring.chains.delete(ring.chains.keys().next().value!)
        const key = `${signalKeyId(f.author)}:${f.session}`
        ring.chains.delete(key)
        const local = atReceiverClock(f, offset)
        ring.chains.set(key, { author: f.author, issuedAtMs: local.issuedAtMs, expiresAtMs: local.expiresAtMs, steps: f.chain.steps, stepMs: f.chain.stepMs, step: 0, value: hexToBytes(f.chain.head) })
      }
      return { author: f.author, recipient, topic: f.topic, ring }
    })
    ring.seq += 1
    // Sender and recipient by key id: the frame names its author, and nobody trusts these fields
    ring.items.push({ seq: ring.seq, from: signalKeyId(author), to: recipient === null ? null : signalKeyId(recipient), topic, payload: { f: frame }, sentAtMs: this.#now() })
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
  async #checkPresenceTick(log: HostLogState, bytes: Uint8Array, to: string | null): Promise<{ readonly author: string; readonly recipient: null; readonly topic: string; readonly ring: SignalRing }> {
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
    if (tick.step > chain.steps || Math.abs(now - at) > REQUEST_FRESHNESS_MS) throw new Error('SIGNAL_REQUEST_STALE')
    if (!checkPresenceChain(chain.value, chain.step, tick.value, tick.step)) throw new Error('SIGNAL_REQUEST_INVALID')
    if (!await this.#canUseSignals(log, chain.author, 'signal')) throw new Error('SIGNAL_UNAUTHORIZED')
    chain.step = tick.step
    chain.value = tick.value
    return { author: chain.author, recipient: null, topic: LOG_PRESENCE_TOPIC, ring }
  }

  /** In-process signal streams (`watchSignals`): each hears what is relayed after its request for it. */
  readonly #watchers = new Set<{ readonly logId: string; readonly signerHex: string; readonly signerId: string; readonly push: (signal: RelayedSignal) => void }>()

  /** A relayed signal to the host's listener and to in-process watchers: a change notice as each watcher may see it (`#signalFor`). */
  #emitSignal(logId: string, signal: RelayedSignal, log?: HostLogState): void {
    try {
      this.signalListener?.(logId, signal)
    } catch {
      // A host's push failure is its own
    }
    for (const w of this.#watchers) {
      if (w.logId !== logId || signal.from === w.signerId || (signal.to !== null && signal.to !== w.signerId)) continue
      w.push(log === undefined ? signal : this.#signalFor(log, w.signerHex, signal))
    }
  }

  /** A change notice as `principalHex` may see it: whole for a reader of the log, `noticeForGuest` otherwise. */
  #signalFor(log: HostLogState, principalHex: string, signal: RelayedSignal): RelayedSignal {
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
      logId: request.logId, signerHex: first.signerHex, signerId: first.signerId,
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
   * reports that are addressed to it: not `from` its `signerId`, and `to` none or it. `signerHex`
   * is for `canReadLog`.
   */
  async authorizeSignalWatch(
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number }>,
  ): Promise<{ readonly signerHex: string; readonly signerId: string; readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }> {
    const { signerHex, ring } = await this.#run(() => this.#checkSignalRequest(request, 'signal_poll'))
    const signerId = signalKeyId(signerHex)
    const body = (request.body ?? {}) as { ring?: unknown; after?: unknown }
    const after = body.ring === ring.id && typeof body.after === 'number' && Number.isSafeInteger(body.after) ? body.after : 0
    const signals = ring.items.filter(i => i.seq > after && i.from !== signerId && (i.to === null || i.to === signerId))
    return { signerHex, signerId, ring: ring.id, cursor: ring.seq, signals }
  }

  /** Operator: whether `principalHex` may still receive signals on `logId` (a host re-checks pushed listeners). */
  async canReadLog(logId: string, principalHex: string): Promise<boolean> {
    return this.#run(async () => this.#canUseSignals(await this.#getLog(logId), principalHex, 'signal_poll'))
  }

  /**
   * Operator: a signal `signalListener` reported, as the host pushes it to `principalHex`'s socket:
   * `null` when it may no longer receive signals on `logId`; a change notice without what only
   * readers of the log may learn (`noticeForGuest`) when it may not read the log.
   */
  async signalFor(logId: string, principalHex: string, signal: RelayedSignal): Promise<RelayedSignal | null> {
    return this.#run(async () => this.#pushedSignal(await this.#getLog(logId), principalHex, signal))
  }

  async #pushedSignal(log: HostLogState, principalHex: string, signal: RelayedSignal): Promise<RelayedSignal | null> {
    return await this.#canUseSignals(log, principalHex, 'signal_poll') ? this.#signalFor(log, principalHex, signal) : null
  }

  /**
   * Operator: the same checks as signalFor for every intended listener, in input order.
   * One push reads one authority head. Recheck on every push, and fail closed for an
   * individual listener if its account lookup fails. Hosts still select recipients by key id.
   */
  async signalForMany(logId: string, principals: readonly string[], signal: RelayedSignal): Promise<readonly (RelayedSignal | null)[]> {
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

/** Relay admission and signal sealing use the same domain, even on a mixed public/private log. */
export function logSignalDomain(genesis: DomainLogGenesis): DomainRecord | undefined {
  return genesis.domains.find(d => d.isDefaultDomain) ?? genesis.domains[0]
}

/** What a log's next change notice names (`LogService.#announced`). */
interface Announced {
  publicBatch?: { domain: string; facts: SignedFact[]; bytes: number } | null
  inlineNodes?: Map<string, Uint8Array>
  entries: string[] | null
  sealed: Map<string, string[]> | null
  sealedCount: number
  lockboxes: boolean
  statements: boolean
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
  readonly author: string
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
/**
 * The id of the notice subscription a device holds for `group` (`registerSubscription` with
 * `device`): the same on every reopen of that device, different for another device of the signer.
 */
export function deviceSubscriptionId(subscriberHex: string, logId: string, group: string, device: string): string {
  return `sub-${bytesToHex(sha256Sync(utf8(`device-subscription:${subscriberHex}:${logId}:${group}:${device}`))).slice(0, 32)}`
}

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
  'getGroupEpochInfo',
  'submitEntry',
  'getLatestCheckpoint',
  'publishCheckpoint',
  'pullAfter',
  'anchorsAfter',
  'putAnchors',
  'certificatesAfter',
  'putCertificates',
  'submitEntries',
  'submitTogether',
  'reconcileUnsequenced',
  'getEntriesByFactIds',
  'registerSubscription',
  'updateSubscriptionTags',
  'unregisterSubscription',
  'deliverNotices',
  'ackNotices',
  'canNotify',
  'badNoticeStatus',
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
  'hasCasNode',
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

export async function authorTimeOf(service: LogServiceApi, authorTimeMs: number | undefined): Promise<number> {
  return authorTimeMs ?? (await service.info()).nowMs
}
