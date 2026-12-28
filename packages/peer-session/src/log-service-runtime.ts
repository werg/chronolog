import type { PublicName } from './public-name.js'
import { DueWork } from './due-work.js'
import { assertGenesisRecords, domainLabel, domainsOf, type LogDomains } from './domain-records.js'
import { evaluateLogAuthority, logTimeKey, type CheckedEntry, checkedEntry } from './log-entries.js'
import { DEFAULT_SETTLEMENT, settlementOf, type ResolvedSettlement } from './log-anchors.js'
import { settlingTimes } from './periods.js'
import { openEnds } from './authority-ends.js'
import { AskBudget, askedPause, CLOCK_NOISE_MS, closesThrough, DEADLINES_EACH, deadlineDates, keepDeadlines, type OpenDate, type Rush, rushed, type ToldDeadlines, voteDueAt } from './vote-due.js'
import { keysBeside, type KeyOf, MAX_KEYS_ASKED, type WholeKey } from './log-keys.js'
import { KEY_SCHEME, assertKnownOptions, bytesToHex, compareBytes, hexToBytes, optionKeys, perfCount, perfMax, sha256Sync, templateOf, throwHostFault, utf8, isPrincipalId, principalOf, type PrincipalId, sameStep, NO_STEP, type StepName, concatBytes, nameInKey, ROOT_TOPIC } from '@chronolog/canonical'
import { verifyMLDSA65Sync } from '@chronolog/crypto'
import type { BatchBound, BatchLimits, BatchProgram } from '@chronolog/materializer/batch-program'
import { ownSealedChecks, parseBatchBindConfig } from './own-seal.js'
import { LOG_PRESENCE_TOPIC, LOG_VOTES_TOPIC } from './log-signals.js'
import { APPLY_OUTBOX, MAX_OUTBOX_DELIVER_BATCH, decodeAnyEntry, decodeEntry, encodeEntry, flowRulePermitsRead, markName, markPath, MAX_ENTRY_CONTENT, onceMark, parseOutboxReceiverKey, readEntry, signDrafts, signsOf, voteParts, writingOf, type EntryHead, type EntryPart, type FactLabel, type LogEntry, spendGuest, encodeKernelCbor, readVoteRoot, readVote, type ShownRows } from '@chronolog/kernel'
import { preloadStateTree, stateParts, type Path, type PartsTree } from '@chronolog/state-tree'
import { selfWordValues } from '@chronolog/state-tree/shown'
import { claimsIn } from '@chronolog/derivations'
import {
  ContentAddressedStore,
  MemoryBytesStore,
  contentResourceHashes,
  casNodeView,
  decodeCasNode,
  plainCasTransferBody,
  parseCasRef,
  readBlobDag,
  readBytesMany,
  type BytesStore,
  type BytesStoreEntry,
  type CasNode,
  type TransferOutcome,
} from '@chronolog/records'
import { decodeStateNode } from '@chronolog/materializer/state-node'
import { contentNamedIn } from '@chronolog/materializer/named-content'
import type { HeldRules } from './ordered-rules.js'
import { createAuthorityEntry, needsMore, setsMore, domainFactKey, factsNamedIn, historyRetentionOf, isBannedSigner, applyAuthorityEntry, epochReaderExpired, AUTHORITY_DOMAIN, AuthorityRegisters, authorityStateOf, capable, mayRestore, deviceSubjectOf, opensWrites, signsAs, signJoinAttestation, canonicalOrgGroups, validOrgGroups, MAX_ATTESTED_GROUPS, type JoinAttestation, verifyHostRequestSignature, guestStanding, guestContentStanding, isJoined, guestLimitsOf, canDecideDerivation, credentialOf, type HostRequestAction, type SignedHostRequest, laterSignedInGuest, guestMaySignal, signedInGuestOf, type SignedInGuest, type KeyLimit, turnsPage } from './datalog-authority.js'
import { workerOf, worksForPersonOf } from './authority-members.js'
import { registerRowAt, registerRowChanges, registerRowPath, registersFromRows } from './authority-index.js'
import { resourceTarget } from './log-authority-view.js'
import { accountSubject, fromOf, PAGE, topicTarget } from '@chronolog/authority'
import { can as canOn, holdsWithin } from './authority-rights.js'
import { contentOf } from './log-programs.js'
import { commandTopics } from './log-session-derivations.js'
import { GENESIS_POSITION } from './domain-records.js'
import { entryHolds, entryRow, outerEntry, signerKeys, signersOf as entrySigners, votedOn, votesBehind, votesDomain, votesNames, votesRecord, votesStanding, votesTogether, type OuterEntry, signersIn } from './entry-log.js'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { hkdfSha256 } from '@chronolog/crypto'
import { LISTED_AT_ONCE, voteOf, type Vote } from './vote-book.js'
import { shownCheck } from './shown-check.js'
import * as Decides from './authority-decides.js'
import { needsLawProof, needsSources, logOf, type AuthorityCheck } from './authority-sources.js'
import { readStatement } from './authority-relations.js'
import { lawProofKey, type LawProofCheckResult } from './laws.js'
import { AuthorityRoots } from './authority-roots.js'
import { earlyBetween, newsBetween, type EarlyAuthority, type SignedAuthority } from './seats-between-logs.js'
import type { ShowRowsAccess } from './show-rows.js'
import { SparedEntries } from './spared-entries.js'
import { decodeTagMail, isTagMail, packTagMail, placeOf, sortTagMail, type TagMail } from './tag-mail.js'
import { keysChanged } from './layered-map.js'
import { signVote, type OwnVote } from './own-votes.js'
import { domainFinalityAt, registryAt } from './datalog-authority.js'
import { inCircle } from './circles.js'
import { checkpointBeside, rootNamed, rootsList, showEarly, showRoot, signersOf } from './signed-root.js'
import { checkRoot, type ShownEntry } from '@chronolog/state-tree/signers'
import { MAX_SIGNERS } from '@chronolog/authority'
import { isSeatGroup } from './authority-seats.js'
import { seatBoxProblem, seatNames } from './seat-secrets.js'
import { laneSegments, type LaneSegment } from './lane-records.js'
import { SessionLanes } from './log-session-lane.js'
import { isSequencePolicy, packCertificate, sequenceBatchDigest, sequenceMembers, unpackCertificate, type PackedCertificate, type SequenceCertificate } from './settled-sequence.js'
import { NOTICE_RESULT_BYTES, NOTICE_RESULT_COUNT, packResults, packResultsFromNodes, type ResultNode } from './log-result-nodes.js'
import { encodeLogWire } from './log-wire.js'
import { contentFrom, contentInStore, type ContentHost } from './content-host.js'
import { isLogHost, type LogHost } from './log-hosts.js'
import { NegentropyIndex } from './negentropy-index.js'
import { NAMED_PARTS } from './log-session-checkpoint-format.js'
import type { AuthorityChange, GivenEntry, JointEntry, SubmitTogetherResult, DomainRecord, DomainLogGenesis, EntryReceipt, StoredLogEntry, LogCheckpoint, OfferedCheckpoint, PublishedCheckpoint, PullAfterResponse, BootRequest, BootCheckpoint, BootResponse, SubmitEntryResult, CopyCompared, CopiesCompared, CopyMessages, CopyStep, CopyPage, TransferredCasNode, PutContentRequest, PendingEntry, RelayedSignal, LogServiceInfo, OpenLogParams, CertificatePage, DomainReached, ContentUnavailable, AuthorityRefusal, SelfAdmitted, SubmitEntriesParams, SubmitRefusal, SubmittedEntry } from './log-session-types.js'
import {
  type LogPrincipalIdentity,
  createLogIdentity,
  type GroupLockbox,
  pseudonymHash,
} from './log-session-identity.js'
import { assertForkBaseBeforeGenesis, familyAdmission, type FamilyRefusal, authorityGenesisOf, isOpen, domainRecordOf, finalityOf } from './log-session-genesis.js'
import { standingOf, type LogStanding } from './authority-standing.js'
import { MAX_LOCKBOX_PRESENCE, COPY_PAGE_ENTRIES, DEFAULT_INGRESS_WINDOW_MS, REQUEST_FRESHNESS_MS, PULL_HAVE_MAX, PULL_PAGE_ENTRIES, BOOT_DELTA_ENTRIES, SUBMIT_BATCH_ENTRIES, LOG_BATCH_BYTES, acceptsDeflate, LOG_SERVICE_CONTENT_BATCH_BYTES, LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES, LOG_CHANGED_SIGNAL, LOG_SERVICE_CONTENT_CLOSURE_NODES, LOG_SERVICE_CONTENT_READ_AHEAD, LOG_SERVICE_CONTENT_READ_AHEAD_MAX, LOG_SERVICE_HOLDS_CONTENT_HASHES, NOTICE_MAX_ENTRIES, MAX_WANTED, PUT_CERTIFICATES_BATCH, noticeTag, noticeForGuest, type LogChangeNotice, errorMessage, type LogServiceMethod, lockboxTag, SIGNED_AHEAD_ENTRIES, type EntryOffer, ENTRY_OFFER_SIGNAL } from './log-session-wire-limits.js'
import { CHRONOLOG_PROTOCOL, isCircle } from '@chronolog/protocol'
import { LogStoreKeys, ofThisBuild, type OfThisBuild, encodeRecord, decodeRecord, type StoredAuthority, type StoredLogMeta, ContentState, contentNamer, type ContentMark } from './log-session-storage.js'
import { genesisBytes, isGenesisOf, readGenesis } from './genesis-parts.js'
import { contentRootOf } from './content-bytes.js'
import { PICTURE_MAX_BYTES, type PictureSet } from './picture.js'
import { signedPicture } from './published-picture.js'
import {
  LogSignalAuthorUnknownError, atReceiverClock, checkSignalChain, decodePresenceTick, isPresenceTick, signalClockOffset, checkLogSignalFrame, decodeLogSignalFrame,
  type LogSignalFrame, type PresenceTick,
} from './log-signal-frame.js'

/** A signer's key as it is stored with a log. `first`: the storage position of the first thing it signed there, null as long as that is only requests. */
type StoredKey = readonly [scheme: string, key: Uint8Array, first: string | null]
interface KnownKey { readonly key: Uint8Array; readonly first: string | null; readonly stored: boolean }

interface HostLogState {
  readonly genesis: DomainLogGenesis
  /** `StoredLogMeta.store`. */
  readonly store: string
  /** The authority registers folded from every authority fact held (provisional: replicas decide finality). */
  authority: AuthorityRegisters
  /** The fold behind `authority`, built on first use and dropped when an authority fact arrives. */
  fold: AuthorityFold | null
  /** What folds it where somebody orders the rules, built on first use. */
  rules?: HeldRules
  /** Names the stored state of the authority: the hash of the state before and the rows a statement changed. */
  authorityVersion: string
  /** Ingress events of the current rate window only. */
  ingressEvents: Array<{ readonly principal: string; readonly eventId: string; readonly time: number }>
  /** `StoredLogMeta.state`: only one that is `open` is there for whoever asks. */
  state: StoredLogMeta['state']
  /** `StoredLogMeta.restored`. */
  restored: boolean
  /** `StoredLogMeta.lacks`. */
  lacks: boolean
  /** `StoredLogMeta.since`. */
  since: Readonly<Record<string, number>>
  /** Whom this service votes as (`#voterOf`). */
  voter?: Voter
}

/** The key this service votes with in a log, after the step `under`, and what it signed there. */
interface Voter { readonly under: string; readonly key: LogPrincipalIdentity; readonly journal: ProtocolStepJournal }

/** The authority domain folded: the registers after each time at which something counts. */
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
  /** The one through which their dates are in `open`. */
  readonly seen: string
  /** Entries dated ahead of the clock when reached: listed once due. */
  readonly deferred: readonly Listed[]
  /**
   * Entries that hide their date, and until when it can lie ahead. A listing counts only from the entry's date on,
   * so every vote up to then lists them again.
   */
  readonly hidden: readonly (readonly [copy: string, untilMs: number])[]
  /** The dates of this domain's entries that aren't closed yet, here or in the authority, thinned out (`markDates`). */
  readonly open: readonly DateMark[]
  /** The times that somebody waits for to be closed (`askClosing`). */
  readonly asked: readonly number[]
  /** The next of the deadlines this service was told of (`ToldDeadlines`), which are kept beside it. */
  readonly due?: number
  /**
   * When `by` began in a log with a past. It closes nothing for a while from then (`closesFrom`), so that whoever has votes
   * of the keys before it, or entries this service lost, can bring them.
   */
  readonly sinceMs?: number
  /** How long somebody has waited there without a pause. */
  readonly rush?: Rush
}
/** From when a voter closes anything (`VoteDuty.sinceMs`). */
const closesFrom = ({ sinceMs }: VoteDuty, { quietMs, intervalMs }: ResolvedSettlement): number => (sinceMs === undefined ? Number.NEGATIVE_INFINITY : sinceMs + Math.max(quietMs, intervalMs))
/** The latest date among entries that came within a short time, when the first and the last of them came. Of those dated ahead: the latest, the first and the latest date. */
type DateMark = readonly [t: number, fromMs: number, untilMs: number]
/** When the first and the last of the entries came that `vote` hasn't looked at. */
interface Came { readonly fromMs: number; readonly untilMs: number }
/** A domain of a log this service votes in: the policy it votes by (null: others do), whether a batch settles its entries, and how often its topics close where they are settled singly. */
interface VotedDomain { readonly domain: string; readonly signs: ResolvedSettlement | null; readonly topics: Pick<ResolvedSettlement, 'closingEveryMs' | 'oneLiarIn'> | null }
const NO_DUTY: Omit<VoteDuty, 'by'> = { closed: -1, cursor: '', seen: '', deferred: [], hidden: [], open: [], asked: [] }
/** A vote this service gave (`vote`). */
export interface ServiceVote extends OwnVote { readonly domain: string }

/** Most domains, and votes on them, that `compareCopies` looks at in one call. */
const MAX_COMPARED = 8192
/** Most entries a run of `vote` lists of one domain, and reads the dates of. */
const VOTE_RUN_ENTRIES = 64 * LISTED_AT_ONCE, SEEN_RUN_ENTRIES = 4096
/** Dates remembered in a domain that somebody waits for: past that the votes come as they do anyway. */
const MAX_ASKED = 256
/** Entries that come within this share of the time a voter waits are one mark: a duty holds a hundred or so, however busy the log is. */
const MARKS_PER_WAIT = 50
/** Whether what somebody sent is a list of times. */
const isTimes = (times: unknown): times is readonly number[] => Array.isArray(times) && times.every(t => Number.isSafeInteger(t) && t >= 0)
/**
 * `marks` with these dates, which came at `now`. Those dated ahead are marks of their own, `[last, first, last]`, each of dates about as
 * far ahead (a tenth): so whoever dates ahead holds up nobody else.
 */
function markDates(marks: readonly DateMark[], times: readonly number[], waitMs: number, now: number, { fromMs, untilMs }: Came): readonly DateMark[] {
  if (times.length === 0) return marks
  const near = waitMs / MARKS_PER_WAIT, here = marks.filter(([t]) => t <= now), ahead = marks.filter(([t]) => t > now)
  const t = times.reduce((a, b) => b > now ? a : Math.max(a, b), Number.NEGATIVE_INFINITY), last = here.at(-1)
  if (t > Number.NEGATIVE_INFINITY) here.splice(last !== undefined && untilMs - last[1] <= near ? -1 : here.length, 1, last !== undefined && untilMs - last[1] <= near ? [Math.max(last[0], t), last[1], untilMs] : [t, fromMs, untilMs])
  for (const t of times) {
    if (t <= now) continue
    const i = ahead.findIndex(([to, from]) => Math.max(to, t) - now <= 1.1 * (Math.min(from, t) - now) + near), one = ahead[i]
    if (one === undefined) ahead.push([t, t, t])
    else if (t > one[0] || t < one[1]) ahead[i] = [Math.max(one[0], t), Math.min(one[1], t), Math.max(one[0], t)]
  }
  return [...here, ...ahead]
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
/** So many keys' early words of an authority are looked at, and so often in a row a log is told what is new. */
const MAX_EARLY = 4, TELL_TURNS = 3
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
  /** An entry that a vote or a certificate names and that isn't here: it is taken whoever wrote it. */
  named: (logId: string, domain: string, id: string) => `${LogStoreKeys.domain(logId, domain)}/nm/${id}`,
  /** Who judges for the domain and wants to hear of entries of keys without a right there (`EntryTaker`), by its id. */
  takers: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/jt/`,
  /** The vote on the authority whose signature stands for this one on another domain (`Vote.signs`), by its copy. */
  signedBy: (logId: string, by: Uint8Array, copy: string) => `${LogStoreKeys.domain(logId, votesDomain(AUTHORITY_DOMAIN))}/sb/${bytesToHex(by)}/${copy}`,
  duty: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/duty`,
  deadlines: (logId: string, domain: string) => `${LogStoreKeys.domain(logId, domain)}/deadlines`,
  /** The logs that owe a vote with no further write, and when (service clock): a service that starts wakes just these. */
  owed: 'vote-owed/',
  nextVote: (logId: string) => `vote-owed/${logId}`,
  /** The logs that go by this one's authority (docs/SHOWN.md §1), by their ids; the latest root of it that each signer signed; and those whose followers are owed news. */
  followers: (logId: string) => `followers/${logId}/`,
  signedRights: (logId: string) => `${LogStoreKeys.log(logId)}rights/`,
  newsOwed: 'news-owed/',
  /** What waits for this service's word on who signs (`CountedDays`). */
  counted: (logId: string) => `${LogStoreKeys.log(logId)}signers-counted`,
  checkpoint: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}cp/${nameInKey(domain)}`,
  /** What each signer offers as the domain's checkpoint, by its id, until enough of them signed the same. */
  /** Set while the domain's current checkpoint may still hold what the log withdrew or hid since: its bundle goes with the next one. */
  outdatedCheckpoint: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}cpo/${nameInKey(domain)}`,
  pruned: (logId: string, domain: string) => `${LogStoreKeys.log(logId)}pruned/${nameInKey(domain)}`,
  /** The latest sign-in a guest's accepted facts carried (`SignedInGuest`), by signer: who may use signals as a signed-in guest. */
  signedInGuest: (logId: string, signerHex: PrincipalId) => `${LogStoreKeys.log(logId)}sg/${signerHex}`,
} as const

/** What a `take_offers` request says: entries of `domain` go to the signal stream of `listener`, but for a while none that these callers hand in. */
export interface TakeOffersBody {
  readonly domain: string
  readonly listener: PrincipalId
  /** That stream is a new one: whoever heard that nobody can check an entry is told that somebody can again. */
  readonly opened?: boolean
  /** By the name an offer gave them (`EntryOffer.from`), and until when. */
  readonly notFrom?: readonly (readonly [from: string, untilMs: number])[]
}
interface EntryTaker { readonly listener: PrincipalId; readonly notFrom: readonly (readonly [string, number])[] }
/** Callers whose entries one voter doesn't want, at most. */
const MAX_NOT_FROM = 256

/** Entries of keys without a right that a service hands on in each window, of one caller and of all. */
export const HANDED_ON = { each: { entries: 120, bytes: 8 << 20 }, all: { entries: 1_200, bytes: 64 << 20 }, windowMs: 60_000 } as const

/** How many keys a service remembers, for all its logs. */
const KEYS_REMEMBERED = 4096
/** So many later votes are looked through for the one that stands for a vote without its signature. */
const FOLLOWERS_READ = 1024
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
/** What a log lacks is named up to this many at once (`compareCopies`). */
const MAX_LACKS_NAMED = 1024
/** Whether a log has the node and everything under it. While some node is `lost`, only a leaf shows that by itself. */
const lostIn = (raw: Uint8Array | null): ReadonlySet<string> => new Set(raw === null ? [] : decodeRecord<readonly string[]>(raw))
const heldWhole = (state: number, hash: string, lost: ReadonlySet<string>): boolean =>
  state >= (lost.size === 0 ? ContentState.WHOLE : ContentState.LEAF) && !lost.has(hash)
/** Nodes read together while content is dropped. */
const CONTENT_DROP_PARALLEL = 32
/** So many nodes of content below a state's parts are looked at for what was withdrawn (`#stateWithout`). */
const STATE_CONTENT_LOOKED_AT = 2_000
/** Nodes looked up together while a declared graph is gone through. */
const CONTENT_WALK_PARALLEL = 128
/** Missing nodes named in one refusal. */
const MAX_ABSENT_NAMED = LOG_SERVICE_HOLDS_CONTENT_HASHES

type NodeRead = CasNode
/** Of `hashes`, the public nodes `cas` has, each checked against its hash. */
async function readNodes(from: ContentHost['read'] | undefined, hashes: readonly string[]): Promise<ReadonlyMap<string, NodeRead>> {
  const out = new Map<string, NodeRead>(), read = from === undefined || hashes.length === 0 ? [] : await from(hashes, 'deflate-raw', { links: true })
  for (const [i, node] of read.entries()) {
    if (!node.ok) throw node.error
    if (node.value !== null) out.set(hashes[i]!, { links: node.value.links!, bytes: node.value.bytes! })
  }
  return out
}

/** A node the log lacks: the root it lies under, and the node that links it (null for a root). `vouched`: shared content says it has it. */
interface AbsentNode { readonly hash: string; readonly root: string; readonly linkedBy: string | null; readonly inLog: string; readonly vouched: boolean }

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
/** The same over the lockboxes, for another host of the log (`#boxPage`). */
const BOX_CURSOR = /^([0-9a-f]{8})\.(?:s(\d{15})|b(\d{15})\.(.*))$/u
const BOX_PAGE = 128
/** The place in the store up to which the holder of a cursor has everything. None for one of another store, or who started from a signed state. */
const readUpTo = ({ store }: Pick<HostLogState, 'store'>, cursor = ''): string => { const at = CURSOR.exec(cursor); return at?.[1] === store ? at[2] ?? '' : '' }
/** From when on this copy has the domain, for an answer, where that isn't from its beginning. */
const sinceOf = ({ since }: Pick<HostLogState, 'since'>, domain: string): { readonly since?: number } => (since[domain] === undefined ? {} : { since: since[domain] })
const newStoreName = (): string => bytesToHex(crypto.getRandomValues(new Uint8Array(4)))
/** The requests that change nothing when they come again. */
const READS: Readonly<Record<HostRequestAction, boolean>> = {
  read: true, copy_size: true, standing: true, fetch_lockbox: true, list_lockboxes: true, lockbox_presence: true,
  // It opens a stream, and its relay remembers it (`#checkSignalRequest`)
  signal_poll: false,
  take_offers: false,
  // Asking twice is asking once
  ask_closing: true,
  store_lockboxes: false, publish_checkpoint: false, delete_log: false, give_copy: false, put_content: false,
}

/** How long another host of a log leaves it to the first to tell others of it (`tell`). */
const OTHER_HOST_TELLS_MS = 10_000

const MAY_NOT_GIVE = 'COPY_UNAUTHORIZED: a device that governs the log gives a copy, or a host that it lists'

/** The date an entry shows, or null where its author is hidden. */
function shownAuthorTime({ entry, at }: StoredLogEntry): number | null {
  return entry === undefined || decodeAnyEntry(entry).head.at !== null ? at : null
}

interface SubmitWaiter {
  readonly items: readonly GivenEntry[]
  readonly caller: string | undefined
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
   * Where public content is that belongs to no log here, each asked for what those before it don't have: an operator's images
   * (docs/PERFORMANCE.md#shared-content-one-copy-per-host), the log that one is a copy of (`contentOfLog`), another host
   * (`contentAt`). `getContent` reads there first, `holdsContent` and the declared-content check take what is whole there as held,
   * and `putContent` accepts its roots. The service writes and deletes nothing there. Whoever asks without naming a log gets this and
   * nothing else, and no part of it that may be taken back (`ContentHost.passing`).
   */
  readonly content?: readonly ContentHost[]
  /**
   * Optional bounded cache of immutable `(logId, authorityVersion)` register + evaluation snapshots
   * (`createLogAuthorityCache`), shared across stateless per-request `LogService` instances in one
   * isolate so repeated requests skip scanning register rows and re-evaluating Datalog authority.
   */
  readonly authorityCache?: LogAuthorityCache
}

/** What a copy of a log takes (`LogService.copySize`). */
export interface CopySize {
  readonly bytes: number
  readonly named: readonly { readonly hash: string; readonly bytes: number | null }[]
}

/** Opaque isolate-scoped cache of immutable `(logId, authorityVersion)` authority snapshots. */
export interface LogAuthorityCache {
  readonly maxEntries: number
  readonly entries: Map<string, {
    readonly registers: AuthorityRegisters
    fold?: { readonly times: readonly number[]; readonly registers: readonly AuthorityRegisters[]; readonly latestTimeMs: number }
  }>
}

/** Create a bounded cache of immutable `(logId, authorityVersion)` authority snapshots for stateless hosts. */
export function createLogAuthorityCache(maxEntries = 64): LogAuthorityCache {
  return { maxEntries: Math.max(1, Math.floor(maxEntries)), entries: new Map() }
}

/** The public content of a log, in the store of its service: what its copies build on, such as warm processes (`LogServiceOptions.content`). Only content is read there. */
export function contentOfLog({ logId, store }: { readonly logId: string; readonly store: BytesStore }): ContentHost {
  const marked = (hashes: readonly string[], ...more: readonly string[]) => readBytesMany(store, [...more, ...hashes.map(h => LogStoreKeys.content(logId, h))])
  const all = contentInStore({
    store,
    async whole(hashes) {
      if (hashes.length === 0) return []
      const [gone = null, ...marks] = await marked(hashes, LogStoreKeys.lostContent(logId)), lost = lostIn(gone)
      return marks.map((raw, at) => raw !== null && heldWhole(decodeRecord<ContentMark>(raw)[0], hashes[at]!, lost))
    },
  })
  return {
    whole: all.whole,
    // The store has other logs' content as well
    async read(hashes, ...how) {
      const [nodes, marks] = await Promise.all([all.read(hashes, ...how), marked(hashes)])
      return nodes.map((node, at) => { const raw = marks[at] ?? null; return raw !== null && decodeRecord<ContentMark>(raw)[0] !== ContentState.NONE ? node : { ok: true, value: null } })
    },
  }
}

const TRANSFER_CACHE_MAX_BYTES = 16 * 1024 * 1024
const LOG_SERVICE_OPTIONS = optionKeys<LogServiceOptions>()(['identity', 'store', 'now', 'origins', 'suspendedAccount', 'prefetch', 'autoVote', 'voteStore', 'content', 'authorityCache'])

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
type NewEntry = Omit<PendingEntry, 'pendingIndex' | 'wants'>
/** An entry of the authority that waits until its giver has given all of them (`LogStoreKeys.given`). */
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
  /** `LogServiceOptions.content`: all of it for a request that names a log, and what is given to anybody. */
  readonly #shared: ContentHost | null
  readonly #sharedWithAll: ContentHost | null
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
  /** Submits waiting to share a storage batch, by log and domain (`submitEntries`). */
  readonly #submitQueues = new Map<string, { waiters: SubmitWaiter[]; scheduled: boolean }>()
  readonly #suspendedAccount: ((logId: string, accountId: string) => boolean) | null
  readonly #prefetch: ((logId: string) => readonly string[] | undefined) | null
  readonly #autoVote: boolean
  /** What this service signed (`voteStore`); beside the logs it is written in the call's own step. */
  readonly #voteStore: BytesStore
  /** By log, its next voting pass (`#wakeVote`). */
  readonly #voteDue = new DueWork()
  /** Compiled batch programs cached for C4 self-sealed ingress verification, keyed by `${moduleHash}:${limits}`. */
  readonly #ownSealPrograms = new Map<string, Promise<BatchProgram | null>>()
  /** Verified `law_show` (`by: 'proof'`) results cached on the service, keyed by `lawProofKey(...)`. */
  readonly #lawProofCache = new Map<string, Exclude<LawProofCheckResult, string>>()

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
    this.#suspendedAccount = options?.suspendedAccount ?? null
    const origins = options?.origins ?? []
    this.#isOrigin = typeof origins === 'function' ? origins : origin => origins.includes(origin)
    this.identity = options?.identity ?? createLogIdentity()
    const store = options?.store ?? new MemoryBytesStore()
    if (!store.conditionalBatch || !store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must write a batch in one step and iterate prefixes')
    this.store = store as ServiceStore
    this.cas = new ContentAddressedStore({ store: this.store })
    this.#cas = new ContentAddressedStore({ store: this.#callStore })
    const content = options?.content ?? []
    const lasting = content.filter(host => host.passing !== true)
    this.#shared = content.length === 0 ? null : contentFrom(content)
    this.#sharedWithAll = lasting.length === 0 ? null : contentFrom(lasting)
    this.#authorityCache = options?.authorityCache ?? null
    if (this.#autoVote) void this.#resumeVotes().catch(() => undefined)
  }

  // --- Store and calls ---

  /** The authority changes of the call in progress: `authorityListener` hears of them once they are stored. */
  readonly #authorityChanges: [logId: string, change: AuthorityChange][] = []
  /** Logs the current run read or changed. */
  readonly #touched = new Set<string>()
  /** What guests handed in, by log and domain (`#countGuest`). */
  readonly #guestRows = new Map<string, Map<string, Uint8Array>>()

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
        for (const logId of this.#hostsChanged) try { this.hostsListener?.(logId) } catch { /* its own fault */ }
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
        for (const logId of this.#touched) { this.#logs.delete(logId); this.#came.delete(logId) }
        for (const place of this.#keysPut) this.#knownKeys.delete(place)
        this.#seq = null
        this.#appended.clear()
        this.#announced.clear()
        throw err
      } finally {
        this.#authorityChanges.length = 0
        this.#hostsChanged.clear()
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

  #saveMeta(log: HostLogState): void {
    const meta: StoredLogMeta = { protocol: CHRONOLOG_PROTOCOL, genesis: genesisBytes(log.genesis), store: log.store, state: log.state, ...(log.restored ? { restored: true } : {}), ...(log.lacks ? { lacks: true } : {}), ...(Object.keys(log.since).length > 0 ? { since: log.since } : {}) }
    this.#put(LogStoreKeys.meta(log.genesis.logId), meta)
  }

  #saveAuthority(log: HostLogState): void {
    log.authorityVersion = this.#putAuthority(log.genesis.logId, this.#storedRegisters.get(log) ?? null, log.authority, log.authorityVersion)
    this.#storedRegisters.set(log, log.authority)
  }

  /** Store the register rows that `registers` has otherwise than `stored` (null: every row). Returns the name of the new state. */
  #putAuthority(logId: string, stored: AuthorityRegisters | null, registers: AuthorityRegisters, before = ''): string {
    const changes = registerRowChanges(stored, registers)
    if (JSON.stringify(stored?.hosts ?? null) !== JSON.stringify(registers.hosts)) this.#noteHosts(logId, registers.hosts)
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

  // --- The other hosts of a log (`HostCopies`) ---

  /** Called when a log lists other hosts than before, or is gone. */
  hostsListener: ((logId: string) => void) | null = null
  readonly #hostsChanged = new Set<string>()
  /** When another host of a log last asked something here, by log and host. */
  readonly #heard = new Map<string, number>()

  #noteHosts(logId: string, hosts: readonly LogHost[] | null): void {
    if (isLogHost(hosts, this.identity.id) && hosts!.length > 1) this.#put(LogStoreKeys.copied(logId), 1)
    else this.#del(LogStoreKeys.copied(logId))
    this.#hostsChanged.add(logId)
  }

  /** The logs whose authority lists this host beside others. */
  copiedLogs(): Promise<readonly string[]> {
    return this.#run(async () => (await this.#keys(LogStoreKeys.copied())).map(key => key.slice(LogStoreKeys.copied().length)))
  }

  /** Where a log is kept and which domains it has, by its authority here. `open`: false while this host doesn't have all of it yet. Null: it isn't here. */
  hostsOf(logId: string): Promise<{ readonly genesis: DomainLogGenesis; readonly open: boolean; readonly hosts: readonly LogHost[] | null; readonly domains: readonly string[]; readonly settlesInBatches: readonly string[] } | null> {
    return this.#run(async () => {
      this.#touched.add(logId)
      const log = this.#logs.get(logId) ?? await this.#load(logId)
      if (log === null || log.state === 'deleted') return null
      const domains = log.authority.began.records.map(({ domain }) => domain)
      return { genesis: log.genesis, open: log.state === 'open', hosts: log.authority.hosts, domains, settlesInBatches: domains.filter(domain => this.#laneSegmentsOf(log, domain) !== null) }
    })
  }

  /** Content that a log names and that this host doesn't have. */
  lacksOf(logId: string): Promise<readonly string[]> {
    return this.#run(async () => { this.#touched.add(logId); const log = this.#logs.get(logId) ?? await this.#load(logId); return log === null || log.state === 'deleted' ? [] : this.#lacking(log) })
  }

  heardFrom(logId: string, host: PrincipalId): number | null { return this.#heard.get(`${logId}/${host}`) ?? null }
  #hearHost({ genesis, authority }: Pick<HostLogState, 'genesis' | 'authority'>, by: PrincipalId): void {
    if (isLogHost(authority.hosts, by)) this.#heard.set(`${genesis.logId}/${by}`, this.#now())
  }

  /** How far this host has read the lockboxes, here and at another host of the log. */
  boxesRead(logId: string, host: PrincipalId): Promise<readonly [here: string, there: string]> {
    return this.#run(async () => await this.#get<readonly [string, string]>(LogStoreKeys.boxesRead(logId, host)) ?? ['', ''])
  }
  noteBoxesRead(logId: string, host: PrincipalId, read: readonly [here: string, there: string]): Promise<void> {
    return this.#run(async () => {
      const before = await this.#get<readonly [string, string]>(LogStoreKeys.boxesRead(logId, host))
      if ((before === null || before[0] !== read[0] || before[1] !== read[1]) && (await this.#meta(logId))?.state === 'open') this.#put(LogStoreKeys.boxesRead(logId, host), read)
    })
  }

  /** Lockboxes after a cursor: first all that are here by their places (`b<seq>.<place>`), then those that came since (`s<seq>`). */
  async #boxPage(log: HostLogState, cursor: string): Promise<{ readonly lockboxes: readonly GroupLockbox[]; readonly more: boolean; readonly next: string }> {
    const { genesis: { logId }, store, authority } = log, at = BOX_CURSOR.exec(cursor), [, , seq, startSeq, place] = at?.[1] === store ? at : []
    const inForce = (rows: readonly (GroupLockbox | null)[]) => rows.filter(lb => lb !== null).filter(lb => this.#inForce(authority, lb))
    const page = async (prefix: string, after: string): Promise<{ readonly rows: readonly BytesStoreEntry[]; readonly more: boolean }> => {
      const rows: BytesStoreEntry[] = []
      for await (const row of this.store.iteratePrefix(prefix, { after: prefix + after, limit: BOX_PAGE + 1 })) if (row.key > prefix + after) { rows.push(row); if (rows.length > BOX_PAGE) break }
      return { rows: rows.slice(0, BOX_PAGE), more: rows.length > BOX_PAGE }
    }
    if (seq === undefined) {
      const start = startSeq ?? String(this.#seq ?? (await this.#get<number>(LogStoreKeys.seq)) ?? 0).padStart(15, '0'), prefix = LogStoreKeys.lockboxes(logId), { rows, more } = await page(prefix, place ?? '')
      return { lockboxes: inForce(rows.map(({ value }) => decodeRecord<GroupLockbox>(value))), more, next: more ? `${store}.b${start}.${rows.at(-1)!.key.slice(prefix.length)}` : `${store}.s${start}` }
    }
    const prefix = LogStoreKeys.lockboxCame(logId), { rows, more } = await page(prefix, seq)
    const places = [...new Set(rows.map(({ value }) => decodeRecord<string>(value)))]
    return { lockboxes: inForce(await this.#getMany<GroupLockbox>(places)), more, next: rows.length === 0 ? cursor : `${store}.s${rows.at(-1)!.key.slice(prefix.length)}` }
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

  /** The newest state of a log's authority that enough of its signers signed, what single keys said of it since, and what shows rows of both. */
  async #signedAuthority(log: HostLogState): Promise<{ readonly signed: SignedAuthority | null; readonly early: readonly EarlyAuthority[]; readonly access: ShowRowsAccess } | null> {
    const { logId } = log.genesis, { lists } = signersOf(logId, log.authority), { need, signers } = lists.get(rootsList(lists, AUTHORITY_DOMAIN))!, { step, proofs } = log.authority.signers, all: { readonly by: PrincipalId; readonly at: SignedRights }[] = []
    const prefix = EntryKeys.signedRights(logId), given = new Map<string, { weight: number; at: SignedRights[] }>()
    for (const { key, value } of await this.#scan(prefix)) {
      const at = decodeRecord<SignedRights>(value), signer = signers[key.slice(prefix.length)]
      if (sameStep(at.under, step)) all.push({ by: key.slice(prefix.length) as PrincipalId, at })
      if (signer === undefined || signer.since > step.number || !sameStep(at.under, step) || at.through >= signer.until * 60_000) continue
      const one = given.get(`${at.through}/${at.root}`) ?? { weight: 0, at: [] }
      given.set(`${at.through}/${at.root}`, { weight: one.weight + signer.weight, at: [...one.at, at] })
    }
    const last = [...given.values()].filter(g => g.weight >= need).sort((a, b) => b.at[0]!.through - a.at[0]!.through)[0]?.at
    const later = all.filter(({ at }) => at.through > (last?.[0]!.through ?? 0)).sort((a, b) => Number(b.by in proofs) - Number(a.by in proofs) || b.at.through - a.at.through).slice(0, MAX_EARLY)
    if (last === undefined && later.length === 0) return null
    const fold = await this.#authorityFold(log), trees = this.#treesOf(logId)
    /** The registers these signed. Null: it says of the log what this service doesn't find in it: not all is here, or its signers lie. */
    const signedOf = ({ through, root }: SignedRights): AuthorityRegisters | null => { const registers = this.#registersBeforeInFold(log, fold, through + 1); return trees.rootOf(registers) === root ? registers : null }
    const registers = last === undefined ? null : signedOf(last[0]!)
    const open = async (domain: string, ids: Iterable<string>) => (await Promise.all([...ids].map(id => this.#storedCopy(logId, domain, id)))).flatMap(row => row?.entry === undefined ? [] : [{ entry: row.entry, sealing: null }])
    const votesOf = (copies: readonly string[]) => open(votesDomain(AUTHORITY_DOMAIN), copies)
    const votes = registers === null ? [] : (await votesOf(last!.map(v => v.copy))).map(showRoot), early: EarlyAuthority[] = []
    for (const { by, at } of later) {
      const state = signedOf(at), [vote] = state === null ? [] : await votesOf([at.copy]), shown = vote === undefined ? null : showEarly(vote, proofs)
      if (state !== null && shown !== null) early.push({ throughMs: at.through, by, ...shown, registers: state })
    }
    const made = await open(AUTHORITY_DOMAIN, [...log.authority.signerSteps.values()].flatMap(s => [s.ask, ...s.words]))
    const by = [...votes.map(v => v.head.by), ...early.map(e => e.vote.head.by), ...made.flatMap(({ entry }) => signersIn(readEntry(decodeEntry(entry))))], known = await this.#keysOf(logId, [...new Set(by.map(id => bytesToHex(id) as PrincipalId))])
    return {
      signed: registers === null ? null : { throughMs: last![0]!.through, votes, registers }, early,
      access: {
        logId, keyOf: id => known.get((typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId)?.key ?? null,
        states: { reading: () => Promise.reject(new Error('SHOW_STATE: a service shows only the authority')) },
        genesis: log.genesis, registers: () => log.authority, treeOf: regs => trees.treeOf(regs),
        authorityEntries: ids => open(AUTHORITY_DOMAIN, ids), outcomes: () => Promise.resolve(null),
      },
    }
  }

  /**
   * Tell the logs here that go by this one what its signed authority says of people who are in them: who lost a right, or has it for longer
   * (docs/SHOWN.md §1). Devices that have both logs do the same where they lie with different services. Returns how many entries that made.
   */
  async tell(logId: string): Promise<number> {
    const prefix = EntryKeys.followers(logId), followers = (await this.#run(async () => {
      this.#del(EntryKeys.newsOwed + logId)
      return this.#keys(prefix)
    })).map(key => key.slice(prefix.length))
    let told = 0
    // A call for each: nobody waits for all of them
    for (const follower of followers) for (let turn = 0, more = 1; turn < TELL_TURNS && more > 0; turn++) told += more = await this.#run(async () => {
      const [log, page] = [await this.#findLog(logId), await this.#findLog(follower)], from = log === null || page === null ? null : await this.#signedAuthority(log)
      if (page === null) this.#del(prefix + follower)
      if (from === null || page === null) return 0
      const signed = from.signed === null ? [] : await newsBetween(page.authority, from.access, from.signed)
      const news = signed.length > 0 ? signed : await earlyBetween(page.authority, from.access, from.signed, from.early)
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
  /** The entries of each log that `vote` hasn't looked at yet. After a restart they count as having come when it looks. */
  readonly #came = new Map<string, Came>()
  /**
   * Per log, what its next notice names (`LogChangeNotice`): the tags of the entries stored since the
   * last one, public ones apart from the others (by domain), each part `null` once more than
   * `NOTICE_MAX_ENTRIES` or after a restore (a listener then syncs), those of the lockboxes, and
   * whether votes or certificates were stored.
   */
  readonly #announced = new Map<string, Announced>()

  #announce(logId: string): Announced {
    let a = this.#announced.get(logId)
    if (a === undefined) this.#announced.set(logId, a = { domains: new Set(), entries: [], sealed: new Map(), sealedCount: 0, lockboxes: [], votes: false, asked: [] })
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
        // Votes are entries like others. Certificates go by a flag alone: a linked member that took none since syncs for them
        entries: announced === undefined ? [] : announced.entries,
        ...(announced === undefined || (announced.sealed !== null && announced.sealed.size === 0) ? {} : { sealed: announced.sealed === null ? null : [...announced.sealed] }),
        ...(announced === undefined || announced.lockboxes?.length === 0 ? {} : { lockboxes: announced.lockboxes }),
        ...(announced?.votes === true ? { votes: true } : {}),
        ...(announced?.domains === null ? {} : { domains: [...announced?.domains ?? []] }),
        ...(announced?.voters === true ? { voters: true } : {}),
        ...(announced === undefined || announced.asked.length === 0 ? {} : { asked: announced.asked }),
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

  /** A log, loaded from the store on first use, that anybody finds here. `by`: who may give it, and fills it while nobody else finds it. */
  async #getLog(logId: string, by?: PrincipalId): Promise<HostLogState> {
    const log = await this.#findLog(logId, by)
    if (log === null) throw new Error(`LOG_NOT_FOUND:${logId}`)
    return log
  }

  async #findLog(logId: string, by?: PrincipalId): Promise<HostLogState | null> {
    this.#touched.add(logId)
    const log = this.#logs.get(logId) ?? (await this.#load(logId))
    if (log === null || !(log.state === 'open' || (log.state === 'filling' && by !== undefined && this.#mayGive(log, by)))) return null
    return log
  }

  #cacheAuthority(logId: string, version: string, registers: AuthorityRegisters): void {
    const cache = this.#authorityCache
    if (cache === null || !version) return
    const key = `${logId}:${version}`
    cache.entries.delete(key)
    cache.entries.set(key, { registers })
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
    let cachedFold: AuthorityFold | null = null
    if (this.#authorityCache !== null) {
      const [loadedMeta, loadedAuth, loadedIngress] = await readTogether(
        this.#meta(logId),
        this.#get<StoredAuthority>(LogStoreKeys.auth(logId)),
        this.#get<HostLogState['ingressEvents']>(LogStoreKeys.ingress(logId)),
      )
      meta = loadedMeta
      if (meta === null || meta.state === 'deleted') return null
      auth = loadedAuth
      ingress = loadedIngress
      if (auth === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}`)
      const cacheKey = `${logId}:${auth.version}`
      const hit = this.#authorityCache.entries.get(cacheKey)
      if (hit !== undefined) {
        this.#authorityCache.entries.delete(cacheKey)
        this.#authorityCache.entries.set(cacheKey, hit)
        authority = hit.registers
        if (hit.fold !== undefined) {
          cachedFold = { times: hit.fold.times, registers: hit.fold.registers, latestTimeMs: hit.fold.latestTimeMs, signers: new Map() }
        }
      } else {
        authority = await this.#readRegisterRows(logId)
        this.#cacheAuthority(logId, auth.version, authority)
      }
    } else {
      meta = await this.#meta(logId)
      // A deleted log keeps only its meta record: it is not found until restored (`giveCopy`)
      if (meta === null || meta.state === 'deleted') return null
      const [loadedAuth, loadedIngress, loadedRegisters] = await readTogether(
        this.#get<StoredAuthority>(LogStoreKeys.auth(logId)),
        this.#get<HostLogState['ingressEvents']>(LogStoreKeys.ingress(logId)),
        this.#readRegisterRows(logId),
      )
      auth = loadedAuth
      ingress = loadedIngress
      authority = loadedRegisters
      if (auth === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}`)
    }
    const genesis = meta.genesis
    const log: HostLogState = {
      genesis,
      store: meta.store,
      authority,
      fold: cachedFold,
      authorityVersion: auth.version,
      ingressEvents: ingress ?? [],
      state: meta.state,
      restored: meta.restored === true,
      lacks: meta.lacks === true,
      since: meta.since ?? {},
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
    if (log.authority.hosts !== null) this.#put(LogStoreKeys.lockboxCame(logId, String(await this.#nextSeq()).padStart(15, '0')), LogStoreKeys.lockbox(logId, lb.group, lb.epoch, lb.recipientHex))
    const announced = this.#announce(logId)
    if (announced.lockboxes === null) return
    if (announced.lockboxes.length < NOTICE_MAX_ENTRIES) announced.lockboxes.push(lockboxTag(logId, lb))
    else announced.lockboxes = null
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
    assertGenesisRecords(genesis)
    assertForkBaseBeforeGenesis(genesis)
    // A genesis may be built long before it is opened (offline, or a retried upload): its age
    // grants nothing, since the creator's facts are judged at their author times.
    // Only a genesis dated ahead of this clock is refused, so the log's clock never starts there.
    if (!Number.isSafeInteger(genesis.createdAtMs) || genesis.createdAtMs < 0 || genesis.createdAtMs > this.#now() + REQUEST_FRESHNESS_MS) {
      throw new Error('GENESIS_FROM_FUTURE: the genesis is dated ahead of the service clock')
    }
    if (
      this.#logs.has(genesis.logId) ||
      (await this.#getBytes(LogStoreKeys.meta(genesis.logId))) !== null
    ) {
      throw new Error('LOG_EXISTS: a log with this genesis is already open')
    }
    const window = genesis.ingressRateLimit?.windowMs
    if (window !== undefined && (!Number.isSafeInteger(window) || window <= 0)) {
      throw new Error('INGRESS_WINDOW_INVALID: windowMs must be a positive integer')
    }
    const names = domainsOf(genesis).records.map(d => d.domain)
    if (new Set(names).size !== names.length || names.includes(AUTHORITY_DOMAIN)) {
      throw new Error('GENESIS_DOMAINS_INVALID')
    }
    const logId = genesis.logId

    const registers = AuthorityRegisters.initial(authorityGenesisOf(genesis))
    const log: HostLogState = {
      genesis, store: newStoreName(), authority: registers, fold: null,
      authorityVersion: '', ingressEvents: [], state: 'open', restored: false, lacks: false, since: {},
    }
    this.#touched.add(logId)
    this.#logs.set(logId, log)
    this.#saveMeta(log)
    this.#saveAuthority(log)
    await this.#nameContent(logId, contentNamer.genesis, contentResourceHashes([genesis]))
    await this.#noteLacks(logId, [parseCasRef(genesis.interpreter)])
    await this.#submitTogether(logId, params)
    return genesis
  }

  // --- Groups and lockboxes ---

  /** Whether the log still names what a kept lockbox holds: the epoch, or in somebody's seat a secret of their own. */
  #inForce(registers: AuthorityRegisters, lb: GroupLockbox): boolean {
    return isSeatGroup(lb.group) ? seatNames(registers, lb) : registers.groups.get(lb.group)?.epochs.has(lb.epoch) === true
  }

  /**
   * Check lockboxes against the log's epochs: one that names an unknown epoch fails the whole
   * batch. A slot (group, epoch, recipient) is written once: a lockbox for a slot already filled
   * (`#inForce`), or filled earlier in the same batch, is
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
        if (registers.groups.get(lb.group)?.epochs.has(lb.epoch) !== true) return { ok: false, reason: `LOCKBOX_EPOCH_UNKNOWN:${lb.group}@${lb.epoch}` }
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
    this.#hearHost(log, signerHex)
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
   * name an epoch of the log; pre-sealed boxes for future devices are allowed. A
   * slot is written once: `present` lists the indexes of lockboxes whose slot was already filled,
   * which keeps its first box. That is success, not a conflict: the recipient holds the epoch's key.
   */
  storeLockboxes(
    logId: string,
    request: SignedHostRequest<{ readonly lockboxes: readonly GroupLockbox[] }>,
  ): Promise<{ readonly ok: true; readonly present: readonly number[] } | { readonly ok: false; readonly reason: string }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId, idOf(request.signer))
      const checked = await this.#checkRequest(log, request, 'store_lockboxes', 'read')
      if (!checked.ok) return checked
      const lockboxes = request.body.lockboxes
      if (isLogHost(log.authority.hosts, checked.signerHex)) return await this.#copyLockboxes(log, lockboxes)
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
      if (boxes.fresh.length > 0) this.#appended.add(logId)
      return { ok: true as const, present: boxes.present }
    })
  }

  /** Lockboxes that another host took: whoever sealed them was judged there. Those in force whose place is empty here come in. */
  async #copyLockboxes(log: HostLogState, lockboxes: readonly GroupLockbox[]): Promise<{ readonly ok: true; readonly present: readonly number[] }> {
    const present: number[] = []
    for (const [i, lb] of lockboxes.entries()) {
      const kept = isPrincipalId(lb?.recipientHex) && this.#inForce(log.authority, lb) ? await this.#get<GroupLockbox>(LogStoreKeys.lockbox(log.genesis.logId, lb.group, lb.epoch, lb.recipientHex)) : lb
      if (kept !== null && this.#inForce(log.authority, kept)) { present.push(i); continue }
      if (kept === lb) continue
      await this.#putLockbox(log, lb)
      this.#appended.add(log.genesis.logId)
    }
    return { ok: true, present }
  }

  /**
   * A recipient's sealed lockbox for a group epoch, asked by the recipient or a key courier (`deliver_keys`): it opens only for
   * its recipient, but whether there is one says who is in a group.
   */
  fetchLockbox(logId: string, request: SignedHostRequest<{ readonly group: string; readonly epoch: string | null; readonly recipientHex: string }>): Promise<GroupLockbox | null> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'fetch_lockbox', null)
      if (!checked.ok) throw new Error(checked.reason)
      const { group, epoch, recipientHex } = request.body
      if (checked.signerHex !== recipientHex && !this.#allows(log, checked.signerHex, 'courier', logId)) {
        throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only the recipient or a key courier')
      }
      const kept = epoch !== null ? await this.#get<GroupLockbox>(LogStoreKeys.lockbox(logId, group, epoch, recipientHex))
        : (await this.#keptFor(log, recipientHex as PrincipalId)).find(lb => lb.group === group) ?? null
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
    request: SignedHostRequest<{ readonly epochs: readonly { readonly group: string; readonly epoch: string; readonly recipients: readonly string[] }[] }>,
  ): Promise<readonly (readonly string[])[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'lockbox_presence', null)
      if (!checked.ok) throw new Error(checked.reason)
      const courier = ['admit', 'courier'].some(a => this.#allows(log, checked.signerHex, a, logId))
      const epochs: readonly unknown[] = Array.isArray(request.body?.epochs) ? request.body.epochs : []
      const asked = epochs.map(e => {
        const { group, epoch, recipients } = (e ?? {}) as { group?: unknown; epoch?: unknown; recipients?: unknown }
        if (typeof group !== 'string' || typeof epoch !== 'string' || !Array.isArray(recipients)) {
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

  /**
   * Take changes of the authority, each judged by itself where its date puts it: the rules of the log decide, and what
   * holds only here (a suspended account, content or a lockbox that is missing). One the log has already is
   * answered as taken. `after`: what the log has past these cursors comes back in the same answer.
   */
  async #submitChanges(logId: string, { items, content, after }: SubmitEntriesParams): Promise<readonly SubmitEntryResult[]> {
    const results = await this.#run(async () => {
      if (content !== undefined) await this.#ingestContent(content)
      const results: SubmitEntryResult[] = []
      for (const item of items) results.push(await this.#submitAuthorityEntry(logId, item))
      return results
    })
    const last = results.findLastIndex(r => r.ok)
    if (last < 0 || typeof after?.entries !== 'string' || typeof after.votes !== 'string') return results
    // Read once the write is done. It only spares a round: where it fails, the changes are taken all the same
    const have = results.flatMap(r => r.ok ? [r.entry.copy] : [])
    const page = await this.pullAfter(logId, AUTHORITY_DOMAIN, after.entries, { votesAfter: after.votes, have, ...(after.reader !== undefined ? { reader: after.reader } : {}) }).catch(() => undefined)
    return page === undefined ? results : results.map((r, i) => i === last ? { ...r, page } as SubmitEntryResult : r)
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
    if (domain === votesDomain(AUTHORITY_DOMAIN)) {
      await this.#rightsSigned(logId, entry)
      if (said !== null) for (const signed of signsOf(said)) this.#put(EntryKeys.signedBy(logId, said.head.by, bytesToHex(signed)), copy)
    }
    this.#appended.add(logId)
    const announced = this.#announce(logId)
    announced.domains?.add(votedOn(domain) ?? domain)
    const tag = noticeTag(logId, domain, copy)
    const began = this.#logs.get(logId)?.authority.began
    const spec = began === undefined ? undefined : domainRecordOf(began, entry.domain)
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
      const results = contentNamer.results(entry.copy), named = await this.#getMany<readonly string[]>([namer, results].map(by => LogStoreKeys.contentNames(logId, by)))
      if (options.again === true && !body && named.every(names => names === null)) continue
      for (const root of named.flatMap(names => names ?? [])) roots.add(root)
      if (body) this.#stripBody(key, entry)
      await this.#nameContent(logId, namer, [])
      await this.#nameContent(logId, results, [])
      forgot = true
    }
    if (!forgot) return
    const current = await this.#get<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
    if (current !== null) {
      // The states of the earlier ones, and the pictures, may show what these entries said. Whoever starts from the current one does without its picture
      const { picture, ...rest } = current
      if (picture !== undefined) this.#put(EntryKeys.checkpoint(logId, domain), rest)
      await this.#nameContent(logId, contentNamer.checkpoint(domain, current.throughMs), rest.bundle?.roots ?? [])
      this.#put(EntryKeys.outdatedCheckpoint(logId, domain), 1)
      await this.#dropCheckpoints(logId, domain, current.throughMs)
    }
    if (options.withdrawn === true && roots.size > 0) {
      const marks = await this.#getMany<ContentMark>([...roots].map(root => LogStoreKeys.content(logId, root))), namer = contentNamer.state(domain)
      const state = marks.some(mark => mark !== null && mark[1] > 0) ? await this.#get<readonly string[]>(LogStoreKeys.contentNames(logId, namer)) : null
      if (state !== null) await this.#nameContent(logId, namer, await this.#stateWithout(state, new Map([...roots].map((root, i) => [root, marks[i]?.[1] ?? 0]))))
    }
  }

  /**
   * What is still to be kept of a state under `names` once nobody may have the content `gone` that its parts lead to: all but the parts that name it and those
   * above them. That may be some way down, in a list or a map of content (`content-map.mjs`), and there it looks until it has everybody who names it (`gone`: how
   * many still do), at `most` nodes: what it finds nothing of goes when the next state comes. Other content of the state may have lost its entries already, so the state alone still keeps it. The next state takes over what is left.
   */
  async #stateWithout(names: readonly string[], gone: ReadonlyMap<string, number>, most = STATE_CONTENT_LOOKED_AT): Promise<readonly string[]> {
    // Each with those it names. The parts come first, then the content from the top down
    const parts = new Map<string, readonly string[]>(), content: string[] = []
    let left = [...gone.values()].reduce((sum, uses) => sum + uses, 0) - names.filter(name => gone.has(name)).length
    for (let next = [...names]; next.length > 0 || content.length > 0;) {
      if (next.length === 0) {
        if (most <= 0 || left <= 0) break
        next = content.splice(0, Math.min(CONTENT_DROP_PARALLEL, most))
        most -= next.length
      }
      const batch = [...new Set(next.splice(0, CONTENT_DROP_PARALLEL))].filter(hash => !parts.has(hash) && !gone.has(hash))
      const read = await Promise.all(batch.map(hash => this.#cas.getRaw(hash, 'public')))
      for (const [i, hash] of batch.entries()) {
        const encoded = read[i] ?? null, node = encoded === null ? null : decodeCasNode(encoded), part = node === null ? null : decodeStateNode(node)
        const below = part === null ? [] : part.links.map(link => link.hash), named = part === null ? node?.links ?? [] : part.content
        parts.set(hash, [...below, ...named])
        for (const name of [...below, ...named]) if (gone.has(name)) left--
        next.push(...below)
        content.push(...named)
      }
    }
    // From the content up to the top, by who names whom
    const above = new Map<string, string[]>()
    for (const [hash, below] of parts) for (const name of below) { const by = above.get(name); if (by === undefined) above.set(name, [hash]); else by.push(hash) }
    const lost = new Set(gone.keys())
    for (const hash of lost) for (const parent of above.get(hash) ?? []) lost.add(parent)
    const kept = new Set<string>(), way = new Set(names)
    for (const hash of way) {
      if (gone.has(hash)) continue
      if (!lost.has(hash)) kept.add(hash)
      else for (const name of parts.get(hash) ?? []) way.add(name)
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
    const logId = log.genesis.logId, spec = domainRecordOf(log.authority.began, domain), again = typeof which === 'number'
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
    const at = LogStoreKeys.fact(logId, domain, name), one = await this.#get<string>(at), began = this.#logs.get(logId)?.authority.began
    // In a public domain an entry has one copy, and its id is that copy's
    const keys = one !== null ? [one] : began !== undefined && domainLabel(domainRecordOf(began, domain)) === 'public' ? [] : (await this.#scan(`${at}/`)).map(row => decodeRecord<string>(row.value))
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
  async #keysBesides(log: HostLogState, parts: readonly { readonly after: string | undefined; readonly rows: readonly StoredLogEntry[] }[], shown: readonly ShownEntry[] = [], extra: readonly PrincipalId[] = []): Promise<WholeKey[]> {
    const wanted = new Map<PrincipalId, string>(shown.map(({ head }) => [bytesToHex(head.by) as PrincipalId, '']))
    for (const id of extra) wanted.set(id, '')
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
   * (`#submitAuthorityEntry`, `giveCopy`): folds take them on the store's word, bound to the
   * id they are stored under (a record whose entry has another id is left out).
   */
  async #authorityEntries(logId: string): Promise<LogEntry[]> {
    const entries = (await this.#scan(EntryKeys.entries(logId, AUTHORITY_DOMAIN))).flatMap(e => {
      const row = decodeRecord<StoredLogEntry>(e.value), entry = row.entry === undefined ? null : readEntry(decodeEntry(row.entry))
      return entry?.id === row.id ? [entry] : []
    })
    // Their hooks compile here, asynchronously, not in the folds that take them
    return entries
  }

  /** What checks what these entries of the authority show of other logs: with `keys` and those that came with earlier ones (`#storeEntry`). */
  async #checkOfShown(logId: string, entries: readonly LogEntry[], keys: readonly WholeKey[] = [], registers?: AuthorityRegisters): Promise<AuthorityCheck | undefined> {
    const showing = entries.filter(needsSources), proving = entries.some(needsLawProof)
    if (showing.length === 0 && !proving && (registers === undefined || !needsMore(registers)) && !entries.some(setsMore)) return undefined
    const known = showing.length === 0 ? new Map<PrincipalId, { readonly key: Uint8Array }>() : await this.#keysOf(logId, [...new Set(showing.flatMap(e => signersIn(e).map(id => bytesToHex(id) as PrincipalId)))])
    const beside = keysBeside(keys)
    const hasPrivate = (this.#logs.get(logId)?.authority.groups.size ?? 0) > 0
    if (proving) {
      for (const e of entries) {
        for (const s of e.says) {
          if (s.relation !== 'law_show') continue
          const a = readStatement(s.relation, s.value)
          if (a === null || a.relation !== 'law_show' || a.by !== 'proof' || a.from === undefined || a.lawSpec === undefined) continue
          const asked = { program: a.program, law: a.law, lawSpec: a.lawSpec, proof: a.from, ...(a.bound === undefined ? {} : { bound: a.bound }) }, key = lawProofKey(asked)
          if (this.#lawProofCache.has(key) || (hasPrivate && await this.#cas.getRaw(a.from, 'public') === null)) continue
          const { runLawProofCheck } = await import('./law-proof-runner.js')
          const verdict = await runLawProofCheck(asked, { cas: this.#cas, partition: 'public' })
          // What is missing may be here next time
          if (verdict !== 'pending' && verdict !== 'sealed') this.#lawProofCache.set(key, verdict)
        }
      }
    }
    return {
      ...shownCheck(id => beside(id) ?? known.get((typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId)?.key ?? null),
      decides: Decides,
      ...(proving ? {
        lawProof: input => this.#lawProofCache.get(lawProofKey(input)) ?? (hasPrivate ? 'sealed' : 'pending'),
      } : {}),
    }
  }

  /** The fold of a log's authority facts in the order they count, with `more` that aren't stored yet. `rules`: what folds it where somebody orders them. */
  async #authorityAt({ genesis, rules }: Pick<HostLogState, 'genesis' | 'rules'>, more: readonly Pick<ReadEntry, 'said' | 'keys'>[] = []) {
    const { logId } = genesis, late = more.map(({ said }) => said!)
    const entries = [...rules?.view.entries().values() ?? await this.#authorityEntries(logId), ...late], check = await this.#checkOfShown(logId, entries, more.flatMap(({ keys }) => keys))
    if (rules === undefined) return evaluateLogAuthority(genesis, entries, check)
    rules.check = check
    await rules.add(late)
    return { registers: rules.view.latest().registers, snapshots: new Map(rules.view.snapshots()), latestTimeMs: rules.view.latestTimeMs }
  }

  /** What folds the rules of a log where somebody orders them, from all that is stored of it; undefined for the others. */
  async #rulesOf(log: HostLogState): Promise<HeldRules | undefined> {
    if (log.rules !== undefined || this.#laneSegmentsOf(log, AUTHORITY_DOMAIN) === null) return log.rules
    const { genesis } = log, { logId } = genesis, { HeldRules } = await import('./ordered-rules.js'), rules = new HeldRules(genesis, ref => this.#verifierBody(ref))
    const entries = await this.#authorityEntries(logId)
    rules.check = await this.#checkOfShown(logId, entries)
    await rules.add(entries, (await this.#scan(EntryKeys.certificates(logId, AUTHORITY_DOMAIN))).map(row => unpackCertificate(logId, AUTHORITY_DOMAIN, decodeRecord<PackedCertificate>(row.value))))
    return log.rules = rules
  }

  /** The fold behind `log.authority`, rebuilt after an authority fact arrives. */
  async #authorityFold(log: HostLogState): Promise<AuthorityFold> {
    if (log.fold !== null) return log.fold
    await this.#rulesOf(log)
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
    // Another host of the log may fetch whatever this one has. It gets no key
    if (cap === 'read' && isLogHost(log.authority.hosts, principalHex)) return true
    return canOn(authorityStateOf(authorityGenesisOf(log.genesis), log.authority), deviceSubjectOf(principalHex), cap, resourceTarget(log.genesis.logId, resource), this.#now())
  }

  /** Whether the log's rights are open to `principalHex` (null: whoever asks unsigned). */
  #reads(log: HostLogState, principalHex: PrincipalId | null): boolean {
    return isOpen(log.genesis) || (principalHex !== null && this.#allows(log, principalHex, 'read', log.genesis.logId))
  }

  /** Whether a member writes anything in `domain` (without it, on the page) under `registers`, those in force at an authored time (`#registersAt`). A sealed entry does not say where: the fold judges its topic. */
  #writesIn(log: HostLogState, registers: AuthorityRegisters, principalHex: PrincipalId, at: number, domain?: string): boolean {
    return holdsWithin(authorityStateOf(authorityGenesisOf(log.genesis), registers), deviceSubjectOf(principalHex), 'write', at, domain)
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
  #maxFutureSkewMs({ authority }: Pick<HostLogState, 'authority'>, domain: string): number {
    return finalityOf(authority, domain, authority.domainFinality.get(domain)?.[0]?.from)?.maxFutureSkewMs ?? DEFAULT_SETTLEMENT.maxFutureSkewMs
  }

  async #submitAuthorityEntry(logId: string, given: SubmittedEntry, now = false): Promise<SubmitEntryResult> {
    const log = await this.#getLog(logId), signers = await this.#signersOf(log, given)
    if (signers?.needsKey() === true) return KEY_NEEDED
    const read = this.#readGiven(logId, domainRecordOf(log.authority.began, AUTHORITY_DOMAIN)!, given, signers)
    const result = 'ok' in read ? read : await this.#judgeAuthorityEntry(log, read, signers!.holds, given.lockboxes ?? [], now)
    // Why, in words, is for those who read the log
    return result.ok || isOpen(log.genesis) || (!('ok' in read) && this.#allows(log, read.said!.by, 'read', logId)) ? result : { ...result, reason: result.code }
  }

  /** `now`: its author asks here and now, from outside the log. */
  async #judgeAuthorityEntry(log: HostLogState, checked: ReadEntry, holds: () => boolean, lockboxes: readonly GroupLockbox[], now: boolean): Promise<Extract<SubmitEntryResult, { readonly ok: true }> | AuthorityRefusal | typeof KEY_NEEDED> {
    const { logId } = log.genesis, { row, said: entry, keys } = checked, said = entry!, factId = said.id
    // Whoever gives one that is here need not be its author: lockboxes that come with it are nobody's word
    const held = await this.#storedCopy(logId, AUTHORITY_DOMAIN, factId)
    if (held !== null) return { ok: true, entry: receiptOf(held) }
    const refused = this.#refusedSigners(log, checked, holds)
    if (refused !== null) return refused
    // A binding declares its module, imports, config and initial state: folds read them from here
    const absent = await this.#absentContent(logId, contentOf(row))
    if (absent !== null) return this.#contentUnavailable(row.id, absent)
    const authorTime = row.at
    // Dated before the log existed: every replica refuses it (`before_genesis`), so it is never stored
    if (authorTime < log.genesis.createdAtMs) {
      return { ok: false, code: 'BEFORE_GENESIS', reason: `BEFORE_GENESIS: authored at ${authorTime}, before the log was created at ${log.genesis.createdAtMs}` }
    }
    const skew = this.#maxFutureSkewMs(log, AUTHORITY_DOMAIN)
    if (authorTime > this.#now() + skew) {
      // Held by replicas until due: the author retries then (nothing about it is wrong)
      return { ok: false, code: 'FACT_FROM_FUTURE', retryAtMs: authorTime - skew, reason: `FACT_FROM_FUTURE: dated more than ${skew} ms ahead; retry at ${authorTime - skew}` }
    }
    const genesis = authorityGenesisOf(log.genesis)
    // Judged where it counts: under the authority before that time, at that time.
    // Fold stored authority facts on first authority write after reopen so corrupted records never admit.
    const fold = await this.#authorityFold(log)
    const { rules } = log, countsAt = rules?.view.positionOf(said) ?? authorTime, prior = this.#registersBeforeInFold(log, fold, countsAt)
    // Whoever isn't on the page yet may have a clock that is behind, and would date the entry into a time that is closed for the others.
    // The keys that say who signs may have been away for days: what they send counts from when the service saw it
    if (now && authorTime < this.#now() - skew && !isJoined(prior, said.by) && !said.says.every(s => s.relation.startsWith('signers_'))) {
      return { ok: false, code: 'FACT_STALE', nowMs: this.#now(), reason: 'FACT_STALE: a key that is not on the page yet dates its entries by the service clock' }
    }
    // Whose word it shows, their keys are here or come with it
    const check = await this.#checkOfShown(logId, [said], keys, prior), beside = keysBeside(keys)
    if (said.shown.length > 0 && signersIn(said).some(id => beside(id) === null)) return KEY_NEEDED
    const res = applyAuthorityEntry(genesis, prior, said, countsAt, check)
    if (!res.ok) return res
    // A key that comes to the log for such an account
    if (this.#isSuspended({ genesis: log.genesis, authority: res.registers }, said.by)) return suspended(said.by)
    const before = log.authority
    // A fact that counts after every held one (the usual case) ends their order: the fold through
    // it is the fold before it plus this fact, so nothing is replayed. One sorting inside the held
    // facts is folded again from the start, taking the held facts on the store's word (they were
    // checked when admitted, and this one just now)
    const atTip = rules === undefined && countsAt > fold.latestTimeMs
    const registers = atTip ? res.registers : (await this.#authorityAt(log, [checked])).registers
    const boxes = await this.#checkLockboxes(log, registers, lockboxes, said.by)
    if (!boxes.ok) { rules?.view.forget(factId); return { ok: false, code: 'LOCKBOX_REJECTED', reason: boxes.reason } }
    await this.#storeEntry(logId, { row, said, keys }, skew)
    this.#askBudget(logId).came(AUTHORITY_DOMAIN)
    this.#authorityIs(log, registers)
    if (atTip) {
      // A role a key never held may now be held: only the positive answers stay known
      const signers = new Map([...fold.signers].filter(([, holds]) => holds))
      log.fold = { times: [...fold.times, authorTime], registers: [...fold.registers, registers], latestTimeMs: authorTime, signers }
    } else {
      log.fold = null
    }
    this.#saveAuthority(log)
    await this.#cameNow(log)
    for (const lb of boxes.fresh) await this.#putLockbox(log, lb)
    await this.#forgetWithdrawn(log, before)
    this.#authorityChanges.push([logId, { before, after: log.authority, factId, authorTimeMs: authorTime }])
    return { ok: true, entry: receiptOf(row) }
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
   * Take a change that somebody makes from outside the log, here and now: a new device's `join`, or what one says while
   * it waits. The rules judge it like any other. What the device then holds comes from the page's grants (to its account,
   * `@signed-in`, its org groups), never from the device. Dated by a clock that is behind, it is refused (`FACT_STALE`) and made again.
   * The answer has what it opens the log with: `genesis`. While it does not read the log that is null, and `standing` says how it stands.
   */
  async selfAdmit(logId: string, given: SubmittedEntry, boot?: BootRequest): Promise<SelfAdmitted | SubmitRefusal> {
    const res = await this.#run(async () => {
      const admitted = await this.#submitAuthorityEntry(logId, given, true)
      if (!admitted.ok) return admitted
      const log = await this.#getLog(logId), by = bytesToHex(decodeEntry(given.entry).head.by) as PrincipalId
      return { ok: true as const, entry: admitted.entry, lockboxes: await this.#lockboxesFor(log, by), ...(this.#reads(log, by) ? { genesis: log.genesis, standing: null } : { genesis: null, standing: this.#standingOf(log, by) }) }
    })
    if (!res.ok || res.genesis === null || boot === undefined || boot.logId !== logId) return res
    const booted = await this.boot(boot).catch(() => undefined)
    return booted === undefined ? res : { ...res, boot: booted }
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
        log = cached !== undefined && cached.state === 'open' ? cached : await this.#run(() => this.#getLog(request.logId))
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
      const groupEpochs = Object.fromEntries([...log.authority.groups].map(([group, { currentEpoch }]) => [group, currentEpoch]))

      const bestCheckpoints: Record<string, OfferedCheckpoint | null> = {}
      const deltaEntries: Record<string, readonly StoredLogEntry[]> = {}
      const cursors: Record<string, string> = {}
      const votes: Record<string, readonly StoredLogEntry[]> = {}
      const voteCursors: Record<string, string> = {}
      const logId = request.logId
      const firstPages: Record<string, BootResponse['firstPages'][string]> = {}
      const visibleSpecs = log.authority.began.all.filter(spec => authenticated || isOpen(log.authority.began, spec.domain))
      const [domainResults, lockboxes] = await readTogether(
        Promise.all(visibleSpecs.map(async spec => {
          const domain = spec.domain
          const best = request.checkpoints === false || log.authority.approvalScope === 'every'
            ? null : this.#standing(log, await this.#getCommitted<LogCheckpoint>(EntryKeys.checkpoint(logId, domain)))
          // A device that holds a cursor goes on from it; one starting from a checkpoint gets the entries
          // dated past its cut, then everything stored since this answer; any other replays from the start
          // One of a store before this one is as good as none
          const at = request.cursors?.[domain], own = at === undefined || at === '' || at.startsWith(log.store) ? at : undefined
          // One that lacks many entries under the signed state is answered as a new one is. It follows the authority by its entries, wherever it is
          const missed = own === undefined || domain === AUTHORITY_DOMAIN || best?.bundle === undefined ? undefined : await this.#entryPage(log, domain, own, BOOT_DELTA_ENTRIES, true)
          const known = missed !== undefined && missed.entries.filter(entry => entry.at <= best!.throughMs).length > SIGNED_AHEAD_ENTRIES ? undefined : own
          const cursor = known ?? (best !== null ? `${log.store}.t${logTimeKey(seqNow)}.${logTimeKey(best.throughMs)}-~` : '')
          // Read independent indexes together from committed storage without holding the write queue
          const [page, voted] = await readTogether(
            known !== undefined && missed !== undefined ? Promise.resolve(missed) : this.#entryPage(log, domain, cursor, BOOT_DELTA_ENTRIES, true),
            // As the entries: past the checkpoint's cut. A device that holds a cursor pulls them from its own
            this.#votePage(log, domain, known === undefined ? cursor : undefined, BOOT_DELTA_ENTRIES, true),
          )
          const before = known !== undefined ? [] : await Promise.all((best?.before ?? []).map(async ([, copy]) => {
            const key = await this.#getCommitted<string>(LogStoreKeys.fact(logId, votesDomain(domain), copy))
            return key && this.#getCommitted<StoredLogEntry>(key)
          }))
          return { domain, best, known, back: own !== undefined, page, voted: { ...voted, entries: [...before.flatMap(vote => vote || []), ...voted.entries] } }
        })),
        principalHex ? this.#lockboxesForCommitted(log, principalHex) : Promise.resolve([]),
      )
      const offered = domainResults.flatMap(({ best, known }) => known === undefined && best !== null ? [best] : [])
      const roots = [...(request.pictures === true ? offered.flatMap(({ picture }) => picture === undefined ? [] : [contentRootOf(picture)]) : []), ...offered.flatMap(({ bundle }) => bundle?.roots ?? [])]
      // Who comes back has the programs from when it was here
      const has = new Set(Array.isArray(request.has) ? request.has : []), parts = domainResults.flatMap(({ best, known, back }) => (known === undefined && best?.bundle !== undefined ? [...best.bundle.first ?? [], ...back ? [] : best.bundle.programs ?? []] : [])).filter(hash => !has.has(hash))
      // On a cold boot of an uncheckpointed domain with entries (e.g. a fresh small page before its
      // first checkpoint), bring its active bound public reducer modules along in the boot answer so
      // the new device does not pay an extra serial `getContent` round trip before it can fold.
      // Skip lazy OS/source/system topics (`source`, `vfs`, `procs`, `$*`) that don't fold on open.
      const coldDomains = new Set(domainResults.filter(({ best, known, back, page }) => known === undefined && !back && best === null && page.entries.length > 0).map(({ domain }) => domain))
      const coldPrograms: string[] = []
      if (coldDomains.size > 0) {
        const seen = new Set<string>([...has, ...parts])
        const addRef = (ref: string | undefined): void => {
          if (typeof ref !== 'string' || !ref.startsWith('cas:sha256-')) return
          try {
            const hash = parseCasRef(ref)
            if (!seen.has(hash)) { seen.add(hash); coldPrograms.push(hash) }
          } catch { /* ignore malformed ref */ }
        }
        for (const [topic, binding] of log.authority.bindings.entries()) {
          if (!coldDomains.has(binding.domain)) continue
          if (topic === 'source' || topic === 'vfs' || topic === 'procs' || topic.startsWith('$')) continue
          addRef(binding.module)
          for (const ref of Object.values(binding.imports)) addRef(ref)
        }
      }
      // Without it the device asks for the same, one round later
      const give = async (hashes: readonly string[], closure: boolean, maxBytes?: number) =>
        (hashes.length === 0 ? [] : (await this.#contentOf(logId, hashes, { encodings: ['deflate-raw'], closure, ...(maxBytes !== undefined ? { maxBytes } : {}) }).catch(() => ({ nodes: [] }))).nodes)
      const content = (await Promise.all([give(roots, true), give([...new Set(parts)], false), give(coldPrograms, true, 262_144)])).flat()
      const signed: Record<string, readonly StoredLogEntry[]> = {}
      const told = new Map(domainResults.flatMap(({ domain, known, voted }) => (known === undefined ? [[domain, votesTogether(voted.entries)] as const] : []))), ofAuthority = told.get(AUTHORITY_DOMAIN)
      // A vote that one on the authority is signed for comes with that one, also where the authority starts later
      if (ofAuthority !== undefined) for (const [by, copy] of [...told.values()].flatMap(({ bare }) => bare)) {
        const signing = await this.#getCommitted<string>(EntryKeys.signedBy(logId, by, copy))
        if (signing === null || ofAuthority.rows.some(row => row.copy === signing)) continue
        const key = await this.#getCommitted<string>(LogStoreKeys.fact(logId, votesDomain(AUTHORITY_DOMAIN), signing)), row = key && await this.#getCommitted<StoredLogEntry>(key)
        if (row) { ofAuthority.rows.push(row); ofAuthority.signed.push(row) }
      }
      for (const { domain, best, known, page, voted } of domainResults) {
        bestCheckpoints[domain] = best === null || known !== undefined ? best : checkpointBeside(best, voted.entries)
        deltaEntries[domain] = page.entries
        cursors[domain] = page.next
        if (known === undefined) { ({ rows: votes[domain], signed: signed[domain] } = told.get(domain)!); voteCursors[domain] = voted.next }
        // Completeness belongs to a domain. A partial sibling must not force another
        // authority read, or another pull of a complete application history.
        if (known === undefined && best === null) {
          firstPages[domain] = { entries: page.entries.length, votes: voted.entries.length, more: page.more || voted.more, ...sinceOf(log, domain) }
        }
      }
      // Who goes on from a cursor has the keys that came first before it. Those of the roots go to who starts from one.
      // On a cold boot, also include bare vote signers and (for small device sets) active device/notary keys so the
      // client does not pay a serial `POST /keys` round trip right after boot for keys behind a checkpoint or sealed entry.
      const coldBoot = Object.keys(request.cursors ?? {}).length === 0
      const coldExtraKeys: PrincipalId[] = coldBoot
        ? [
            this.identity.id,
            ...(log.authority.devices.size <= 16 ? [...log.authority.devices.keys()].filter(id => id !== principalHex) : []),
          ]
        : []
      const keys = await this.#keysBesides(
        log,
        domainResults.map(({ domain, known, page }) => ({ after: known, rows: [...page.entries, ...(votes[domain] ?? signed[domain] ?? [])] })),
        offered.flatMap(cp => cp.votes),
        coldExtraKeys,
      )
      const startless = request.checkpoints === false ? [] : domainResults.flatMap(({ domain, best }) => (best === null && log.since[domain] !== undefined ? [domain] : []))
      return {
        authenticated, principalHex, genesis: log.genesis, keys,
        firstPages, bestCheckpoints, content, deltaEntries, cursors, votes, voteCursors, nowMs: this.#now(), groupEpochs, ...(prefetch ? { prefetch } : {}), ...(this.#sharedWithAll === null ? {} : { givesContent: true as const }), ...(startless.length > 0 ? { startless } : {}), ...(log.restored ? { restored: log.store } : {}),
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
   * Store up to `SUBMIT_BATCH_ENTRIES` entries of one domain, `authority` and the votes on a domain too; a result per item.
   * Each is checked by itself: its signatures, who may write what (the rules of the log), the epoch it is sealed under
   * (`EPOCH_ROTATION_REQUIRED`), and how many of them come at once (`INGRESS_RATE_LIMITED`).
   */
  submitEntries(logId: string, params: SubmitEntriesParams, caller?: string): Promise<readonly SubmitEntryResult[]> {
    if (params.items.length > SUBMIT_BATCH_ENTRIES) return Promise.reject(new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`))
    if (params.items.length === 0) return Promise.resolve([])
    if (params.domain === AUTHORITY_DOMAIN) return this.#submitChanges(logId, params)
    // When small public CAS nodes ride inline on `submitEntries`, ingest them and the facts in
    // one atomic service transaction (1 RTT instead of `putContent` + `submitEntries`).
    if (params.content !== undefined) {
      const content = params.content
      if (content.logId !== logId) return Promise.reject(new Error('CONTENT_UNAUTHORIZED:REQUEST_LOG_MISMATCH'))
      return this.#run(async () => {
        // Where a root lacks a node, the entries that declare it say so, each for itself
        const { plainNodes } = await this.#ingestContent(content)
        const stored = await this.#submitEntries(logId, params.domain, params.items, params.items.map(() => caller), plainNodes)
        await this.#nameResults(content)
        return stored
      })
    }
    // Coalesce durable writes; each entry still gets its own result.
    const key = `${logId}\0${params.domain}`
    return new Promise<readonly SubmitEntryResult[]>((resolve, reject) => {
      let q = this.#submitQueues.get(key)
      if (q === undefined) this.#submitQueues.set(key, (q = { waiters: [], scheduled: false }))
      q.waiters.push({ items: params.items, caller, resolve, reject })
      if (!q.scheduled) this.#scheduleSubmits(key, logId, params.domain)
    })
  }

  /**
   * Store entries of several domains of a log, `authority` too, all or none. Each is checked in
   * order, under what the ones before it leave: a member's admission with its first write, a key
   * group's epoch with its lockboxes and what is sealed under it. An entry the log holds already
   * counts as stored, so the call may be repeated when its answer was lost.
   */
  submitTogether(logId: string, params: { readonly entries: readonly JointEntry[]; readonly content?: PutContentRequest }, caller?: string): Promise<SubmitTogetherResult> {
    return this.#run(async () => ({ ok: true as const, entries: await this.#submitTogether(logId, params, caller) }))
      .catch((err: unknown) => {
        if (err instanceof JointRefusal) return { ok: false as const, index: err.index, refusal: err.refusal }
        throw err
      })
  }

  async #submitTogether(logId: string, { entries = [], content }: Pick<OpenLogParams, 'entries' | 'content'>, caller?: string): Promise<EntryReceipt[]> {
    if (entries.length > SUBMIT_BATCH_ENTRIES) throw new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`)
    if (content !== undefined && content.logId !== logId) throw new Error('CONTENT_UNAUTHORIZED:REQUEST_LOG_MISMATCH')
    const taken = content === undefined ? undefined : await this.#ingestContent(content), plainNodes = taken?.plainNodes
    if (taken !== undefined && taken.refused !== null) throw new Error(taken.refused)
    const stored: EntryReceipt[] = []
    for (const [index, { domain, lockboxes, ...item }] of entries.entries()) {
      const refuse = (refusal: JointRefusal['refusal']): never => { throw new JointRefusal(index, refusal) }
      let result: SubmitEntryResult
      if (domain === AUTHORITY_DOMAIN) result = await this.#submitAuthorityEntry(logId, lockboxes === undefined ? item : { ...item, lockboxes })
      else {
        if (lockboxes !== undefined) return refuse({ ok: false, code: 'LOCKBOX_REJECTED', reason: 'Lockboxes go with the entry of the authority that starts or lists their epoch' })
        result = (await this.#submitEntries(logId, domain, [item], [caller], plainNodes))[0]!
      }
      if (!result.ok) return refuse(result)
      stored.push(result.entry)
    }
    if (content !== undefined) await this.#nameResults(content)
    return stored
  }

  #scheduleSubmits(key: string, logId: string, domain: string): void {
    const q = this.#submitQueues.get(key)!
    q.scheduled = true
    // A waiter hears of its entries once they are stored, or that they are not
    const taken: SubmitWaiter[] = []
    this.#run(() => this.#flushSubmits(key, logId, domain, taken)).then(results => {
      let at = 0
      for (const w of taken) w.resolve(results.slice(at, at += w.items.length))
    }, err => { for (const w of taken) w.reject(err) })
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
      this.#scheduleSubmits(key, logId, domain)
    }
    return this.#submitEntries(logId, domain, taken.flatMap(w => w.items), taken.flatMap(w => w.items.map(() => w.caller)))
  }

  /** Check each item independently; a retry answers with the entry already stored. */
  async #submitEntries(
    logId: string,
    domain: string,
    items: readonly GivenEntry[],
    callers: readonly (string | undefined)[],
    inlineNodes?: ReadonlyMap<string, Uint8Array>,
  ): Promise<SubmitEntryResult[]> {
    this.#touched.add(logId)
    const log = this.#logs.get(logId) ?? (await this.#load(logId))
    if (!log || log.state !== 'open') return items.map(() => ({ ok: false, code: 'UNKNOWN_LOG', reason: `Log ${logId} not found` }))
    const spec = domainRecordOf(log.authority.began, domain), on = votedOn(domain)
    if (items.length > SUBMIT_BATCH_ENTRIES) throw new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`)
    const batch = new Map<string, PendingEntry>()
    if (on === null) await this.#closeDeadlines(log)
    const evaluations = new Map<number, AuthorityRegisters>()
    const admitted: (SubmitEntryResult | PendingEntry)[] = []
    for (const [i, item] of items.entries()) admitted.push(await this.#admitEntry(log, spec, on, item, callers[i], batch, evaluations))
    const pending = [...batch.values()]
    if (pending.length === 0) return admitted as SubmitEntryResult[]
    if (inlineNodes !== undefined && inlineNodes.size > 0) {
      const announced = this.#announce(logId)
      const map = announced.inlineNodes ??= new Map<string, Uint8Array>()
      for (const [h, b] of inlineNodes) map.set(h, b)
    }
    const skew = this.#maxFutureSkewMs(log, on ?? domain)
    const entries: StoredLogEntry[] = []
    for (const entry of pending) entries.push(await this.#storeEntry(logId, entry, skew))
    if (on === null) { this.#askBudget(logId).came(domain, pending.length); await this.#cameNow(log) }
    const by = this.#dutyPolicy(log, domain) === null ? {} : { by: this.identity.id }, at = this.#now()
    return admitted.map(a => {
      if (!('pendingIndex' in a)) return a
      const row = entries[a.pendingIndex]!, dated = shownAuthorTime(row)
      return { ok: true, entry: { ...receiptOf(row), ...(a.wants.length > 0 ? { wants: a.wants.slice(0, MAX_WANTED) } : {}) }, ...(dated !== null && Math.abs(at - dated) > CLOCK_NOISE_MS ? { clock: { ...by, at } } : {}) }
    })
  }

  /** Load & cache a batch program from this service's CAS for C4 self-sealed entry verification. */
  #loadOwnSealProgram(moduleHash: string, limits: BatchLimits): Promise<BatchProgram | null> {
    const key = `${moduleHash}:${limits.maxGuard}:${limits.memoryBytes}:${limits.judgeFuel}`
    let pending = this.#ownSealPrograms.get(key)
    if (pending === undefined) {
      pending = (async () => {
        const [{ loadBatchProgram, BatchProgramError }, bytes] = await Promise.all([
          import('@chronolog/materializer/batch-program'),
          readBlobDag(this.#cas, moduleHash, 'public', { canonical: true, maxBytes: 64 * 1024 * 1024 }).catch(() => null),
        ])
        if (bytes === null) return null
        return await loadBatchProgram(moduleHash, bytes, limits).catch((err: unknown) => {
          if (err instanceof BatchProgramError) return null
          throw err
        })
      })()
      this.#ownSealPrograms.set(key, pending)
      pending.then(p => { if (p === null) this.#ownSealPrograms.delete(key) }, () => { this.#ownSealPrograms.delete(key) })
    }
    return pending
  }

  /**
   * Cryptographically verify a C4 self-sealed entry (`seal === null && ownSeal !== null`) at ingress.
   * Rejects malformed wire envelopes, mutated dates/seeds/parts, unknown bindings, or bad signatures.
   */
  async #verifyOwnSealed(
    log: HostLogState,
    outer: OuterEntry,
    keyOf: KeyOf,
  ): Promise<{ readonly status: 'verified' | 'invalid' | 'missing_key'; readonly keyOf: KeyOf }> {
    if ('sealing' in outer.entry || outer.entry.seal !== null || outer.entry.head.at === null) {
      return { status: 'invalid', keyOf }
    }
    const domain = outer.entry.head.domain
    if (votedOn(domain) !== null) return { status: 'invalid', keyOf }
    const parsed = readEntry(outer.entry, outer)
    if (parsed.ownSeal === null || parsed.commands.length !== 1) return { status: 'invalid', keyOf }
    const topic = parsed.commands[0]!.topic, input = parsed.commands[0]!.input
    if (!(input instanceof Uint8Array)) return { status: 'invalid', keyOf }

    // Look up the active batch binding covering `topic` in `domain`
    const tmpl = templateOf(topic, domain)
    let binding = log.authority.bindings.get(topic) ?? (tmpl === undefined ? undefined : log.authority.bindings.get(tmpl))
    if (binding === undefined || binding.domain !== domain || binding.interpreter !== 'batch') {
      binding = [...log.authority.bindings.values()].find(b =>
        b.domain === domain && b.interpreter === 'batch' && (b.topics.includes(topic) || (tmpl !== undefined && b.topics.includes(tmpl))),
      )
    }
    if (binding === undefined) return { status: 'invalid', keyOf }
    const cfg = parseBatchBindConfig(binding)
    if (cfg === null) return { status: 'invalid', keyOf }
    const program = await this.#loadOwnSealProgram(cfg.moduleHash, cfg.limits)
    if (program === null) return { status: 'invalid', keyOf }

    let own: BatchBound | null
    try {
      const place = { log: hexToBytes(log.genesis.logId), domain, creator: hexToBytes(log.genesis.creator) }
      own = program.bound({ config: cfg.program, place }, [{ payload: input, seal: parsed.ownSeal }])[0] ?? null
    } catch {
      return { status: 'invalid', keyOf }
    }
    const named: BatchBound | null = own === null || cfg.below === ''
      ? own
      : { ...own, uses: own.uses.map(u => ({ ...u, name: cfg.below + u.name })) }

    // Resolve any extra signer keys referenced in `meta.signatures` that weren't in outer `entrySigners`
    let resolvedKeyOf = keyOf
    const extraNeeded = own?.entry === undefined ? [] : [...new Set(own.entry.signatures.map(s => bytesToHex(s.by) as PrincipalId))].filter(id => keyOf(id) === null)
    if (extraNeeded.length > 0) {
      const extraKnown = await this.#keysOf(log.genesis.logId, extraNeeded)
      resolvedKeyOf = id => keyOf(id) ?? extraKnown.get((typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId)?.key ?? null
    }

    const checks = ownSealedChecks(outer, parsed, { own, named }, resolvedKeyOf)
    if (checks === null) return { status: 'invalid', keyOf: resolvedKeyOf }
    if ('missing' in checks) return { status: 'missing_key', keyOf: resolvedKeyOf }
    if (checks.length === 0) return { status: 'invalid', keyOf: resolvedKeyOf }
    const ok = checks.every(c => verifyMLDSA65Sync(c.publicKey, c.message, c.signature))
    return { status: ok ? 'verified' : 'invalid', keyOf: resolvedKeyOf }
  }

  /** The signers of what somebody gave. Null where it is no entry at all. */
  async #signersOf(log: HostLogState, { entry, keys }: GivenEntry, batch: ReadonlyMap<string, PendingEntry> = new Map()): Promise<GivenSigners | null> {
    const logId = log.genesis.logId
    let outer: OuterEntry, ids: PrincipalId[]
    try { outer = outerEntry(entry); ids = entrySigners([entry]).map(id => bytesToHex(id) as PrincipalId) } catch (err) { throwHostFault(err); return null }
    const beside = keysBeside(keys), left = ids.filter(id => beside(id) === null), known = left.length === 0 ? null : await this.#keysOf(logId, left)
    let keyOf: KeyOf = id => beside(id) ?? known?.get((typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId)?.key ?? null
    let ownMissingKey = false
    let held: boolean | undefined
    if (outer.entry.seal === null) {
      if (!('sealing' in outer.entry) && votedOn(outer.entry.head.domain) === null && readEntry(outer.entry, outer).ownSeal !== null) {
        const res = await this.#verifyOwnSealed(log, outer, keyOf)
        keyOf = res.keyOf
        held = res.status === 'verified'
        ownMissingKey = res.status === 'missing_key'
      } else {
        held = [...batch.values()].some(({ said }) => said !== null && votesBehind(said).some(name => votesNames(outer).includes(name))) || await this.#followed(logId, outer)
      }
    }
    const holds = () => held ??= entryHolds(outer, keyOf)
    return { outer, keyOf, holds, needsKey: () => (left.length > 0 || ownMissingKey) && !holds() }
  }

  /** Whether a vote here names this one, which came without its signature: whoever gave that one signed for both (docs/ENTRY_FORMAT.md §11). */
  async #followed(logId: string, outer: OuterEntry): Promise<boolean> {
    const { entry: { head } } = outer, names = votesNames(outer)
    if (votedOn(head.domain) === null || head.at === null) return false
    if (await this.#signedByOther(logId, outer) !== null) return true
    const prefix = EntryKeys.byTime(logId, head.domain)
    for await (const { value } of this.store.iteratePrefix(prefix, { after: `${prefix}${logTimeKey(head.at)}-~`, limit: FOLLOWERS_READ })) {
      const row = await this.#get<StoredLogEntry>(decodeRecord<string>(value)), vote = row?.entry === undefined ? null : outerEntry(row.entry).entry
      if (vote !== null && 'parts' in vote && votesBehind(vote).some(name => names.includes(name))) return true
    }
    return false
  }
  /** The vote on the authority that this one is signed by, where one is (`Vote.signs`): by its copy. */
  #signedByOther(logId: string, { entry: { head }, copy }: OuterEntry): Promise<string | null> { return this.#get<string>(EntryKeys.signedBy(logId, head.by, bytesToHex(copy))) }

  /** What somebody gave, read and found to belong in `spec`'s domain; nothing of it is checked yet but its form. */
  #readGiven(logId: string, spec: DomainRecord, { entry }: GivenEntry, signers: GivenSigners | null): { readonly ok: false; readonly code: 'ENTRY_INVALID'; readonly reason: string } | ReadEntry {
    try {
      const { row, outer } = entryRow(logId, spec, entry)
      return { row, outer, said: 'sealing' in outer.entry ? null : readEntry(outer.entry, outer), keys: signerKeys([entry], signers!.keyOf) }
    } catch (err) { throwHostFault(err); return { ok: false, code: 'ENTRY_INVALID', reason: errorMessage(err) } }
  }

  /**
   * Whether this vote says early, for the logs that go by this one, what its authority is (docs/SHOWN.md §1): one of the owner's proofs or a device that is on the log, of the time
   * of an entry there, and once for each. So nobody fills the log by it. Whether it is so is looked at when it is passed on (`#signedAuthority`).
   */
  async #saysEarly(log: HostLogState, entry: ReturnType<typeof decodeAnyEntry>, by: PrincipalId): Promise<boolean> {
    const { authority } = log, { logId } = log.genesis
    if (authority.askedMs === 0 || 'sealing' in entry || !(by in authority.signers.proofs || (isJoined(authority, by) && !authority.revoked.has(by)))) return false
    const said = readVoteRoot(entry.parts.filter(([name]) => name !== 'after')), of = said?.root ?? null
    if (said === null || of === null || of.through === null || of.authority !== of.through || entry.parts.some(([name]) => !['request', 'after', 'under', 'root', 'out', 'signs', 'approved', 'with'].includes(name))) return false
    const had = await this.#get<SignedRights>(EntryKeys.signedRights(logId) + by)
    if (had !== null && had.through >= of.through) return false
    return this.#registersBeforeInFold(log, await this.#authorityFold(log), of.through + 1).timeMs === of.through
  }

  /** Whether this key signs the log's roots, or a policy of `domain` names it, or a role that it held at some state of the authority. */
  async #mayVote(log: HostLogState, domain: string, by: PrincipalId): Promise<boolean> {
    if ((log.authority.domainFinality.get(domain) ?? []).some(({ verifier: { policy } }) => isSequencePolicy(policy) && sequenceMembers(policy).some(m => principalOf(m.key) === by))) return true
    if (Object.hasOwn(log.authority.signerLists.get(rootsList(log.authority.signerLists, domain))?.signers ?? {}, by)) return true
    for (const policy of this.#policiesOf(log, domain)) if (await this.#maySign(log, policy, by)) return true
    return false
  }

  /** Whether a reader of `label`'s epoch had lost read by `atMs`: what is sealed for it then would still reach them. */
  async #epochOver(log: HostLogState, label: string, epoch: string, atMs: number, evaluations: Map<number, AuthorityRegisters>): Promise<boolean> {
    const registers = await this.#registersAt(log, atMs, evaluations)
    return epochReaderExpired(authorityGenesisOf(log.genesis), registers, label, epoch, atMs)
  }

  /**
   * An entry's guest standing (`guestStanding`) under `registers`, the authority through its author
   * time, as every replica judges it: the topic of every command open to guests, and nothing else in
   * it but what `GUEST_NOTES` names. The latest authority only narrows
   * it: a ban or a closed topic since refuses it, as it would any guest write dated back. An
   * admission since does not: its author is a member there, so no guest, yet its write, on its way
   * when the admission folded, was a guest's at its time.
   */
  async #guestOf(log: HostLogState, registers: AuthorityRegisters, domain: string, entry: LogEntry, batch: ReadonlyMap<string, PendingEntry>): Promise<{ readonly account: string | null; readonly joins?: unknown } | undefined> {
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
      // Claims that a guest makes after its command: each has to name an entry
      // of commands that this same guest wrote here, or gives before it in the same request (`batch`)
      for (const { context } of claims) {
        const of = (context as { readonly of?: unknown } | null)?.of
        if (typeof of !== 'string' || !/^[0-9a-f]{64}$/u.test(of)) return undefined
        const beside = batch.get(of), prior = beside === undefined ? (await this.#storedCopy(log.genesis.logId, domain, of))?.entry : undefined
        const said = beside !== undefined ? beside.said : prior === undefined ? null : readEntry(decodeEntry(prior))
        if (said === null || said.by !== authorHex || commandTopics(said).length === 0) return undefined
      }
      standing = guestContentStanding(genesis, log.authority, authorHex, credentialOf(entry), this.#now())
    }
    return standing
  }

  /**
   * Count what a guest hands in, an entry or an upload: twice what a domain takes of its guests, by this service's clock and in its memory. What counts in
   * the log every replica counts by itself (`spendGuest`); this only keeps somebody from filling the store with what counts nowhere, and with content.
   * An upload names no domain: it goes on the count of the first one that takes one more.
   */
  #countGuest(log: HostLogState, domains: readonly string[], guest: { readonly key: string; readonly account: string | null; readonly bytes: number }): SubmitEntryResult | null {
    const { logId } = log.genesis, nowMs = this.#now()
    let refused: SubmitEntryResult = { ok: false, code: 'UNAUTHORIZED', reason: 'no domain takes anything of guests' }
    for (const domain of domains) {
      const limits = guestLimitsOf(log.authority, domain), at = `${logId}/${domain}`, held = this.#guestRows.get(at) ?? new Map<string, Uint8Array>()
      const spent = spendGuest(held, nowMs, guest, { ...limits, perKey: 2 * limits.perKey, perNewKey: 2 * limits.perNewKey, perAccount: 2 * limits.perAccount, perDomain: 2 * limits.perDomain })
      if ('rows' in spent) {
        for (const [who, row] of spent.rows) if (row === null) held.delete(who); else held.set(who, row)
        this.#guestRows.set(at, held)
        return null
      }
      if (spent.refused === 'too_large') return { ok: false, code: 'ENTRY_INVALID', reason: `GUEST_ENTRY_TOO_LARGE:${limits.maxEntryBytes}` }
      refused = { ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: guest.key, bucket: BigInt(Math.floor(nowMs / limits.windowMs)) }
    }
    return refused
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
      const { group, epoch } = outer.entry.sealing, key = given.keyOf(head.by), listed = log.authority.groups.get(bytesToHex(group))?.pseudonyms.get(bytesToHex(epoch))
      return key !== null && listed?.has(pseudonymHash(key)) === true
    }
    return !this.#isStranger(log, by) || (on !== null && await this.#mayVote(log, on, by))
  }

  /**
   * Check one entry for a batch: a refusal, one already sequenced, or one to sequence now. `on`: the domain it votes on.
   * Whoever a policy of that domain ever let vote may write there. Which votes count for which times, and what they come
   * to, is for the replicas.
   */
  async #admitEntry(log: HostLogState, spec: DomainRecord | undefined, on: string | null, given: GivenEntry, caller: string | undefined, batch: Map<string, PendingEntry>, evaluations: Map<number, AuthorityRegisters>): Promise<SubmitEntryResult | PendingEntry> {
    const refuse = (code: 'ENTRY_INVALID' | 'INVALID_SIGNATURE' | 'UNAUTHORIZED' | 'BEFORE_GENESIS' | FamilyRefusal, reason: string): SubmitEntryResult => ({ ok: false, code, reason })
    const signers = await this.#signersOf(log, given, batch)
    const read = spec === undefined ? { ok: false, code: 'UNKNOWN_DOMAIN', reason: `Domain ${on === null ? '' : 'of the votes on '}${on ?? ''} not found` } as const : this.#readGiven(log.genesis.logId, spec, given, signers)
    if ('ok' in read) return signers?.needsKey() === true ? KEY_NEEDED : await this.#tells(log, on, signers) ? read : STRANGER
    const { row, outer, said, keys } = read, { genesis } = log, { logId, createdAtMs } = genesis, { domain, label } = row
    // A batch names it, so it has its place in the order: nobody's rights at its date, nor a key that was replaced since, change that. Asked only where it would be refused
    let noted: boolean | undefined
    const isNamed = async (): Promise<boolean> => (noted ??= on === null && (await this.#get(EntryKeys.named(logId, domain, row.id))) !== null)
    // A withdrawn entry is never sequenced again, however it is sealed
    if (log.authority.withdrawn.has(domainFactKey(domain, row.id))) return refuse('UNAUTHORIZED', 'FACT_WITHDRAWN: a moderator withdrew this entry')
    // A retry of an entry this log holds is answered with the one it holds, before anything that can
    // change since it was stored (the clock, the author's standing, an epoch's readers, the rate
    // window): an attempt whose answer was lost then settles on the retry, and the author never
    // takes an entry the log holds for refused (and drops it, past the cursor that brought it)
    const inBatch = batch.get(row.copy)
    if (inBatch !== undefined) return inBatch
    const held = await this.#storedCopy(logId, domain, row.copy)
    if (held !== null) {
      // A vote that came without its signature has one from now on, for whoever asks for it by name
      if (on !== null && held.entry !== undefined && held.entry.length < row.entry!.length && signers!.holds()) for (const { key } of await this.#stored(logId, domain, row.copy)) this.#put(key, { ...held, entry: row.entry! })
      return { ok: true, entry: receiptOf(held) }
    }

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
    const skew = this.#maxFutureSkewMs(log, on ?? domain)
    if (shown !== null && shown > this.#now() + skew) return { ok: false, code: 'FACT_FROM_FUTURE', retryAtMs: shown - skew, reason: `FACT_FROM_FUTURE: dated more than ${skew} ms ahead; retry at ${shown - skew}` }
    if ('sealing' in outer.entry) {
      const epoch = bytesToHex(outer.entry.sealing.epoch), epochs = log.authority.groups.get(label)
      if (epochs?.epochs.has(epoch) !== true) return { ok: false, code: 'EPOCH_UNKNOWN', reason: `Group ${label} has no epoch ${epoch} on the log` }
      // Sealed under a key from before the last change of it
      if (epoch !== epochs.currentEpoch && !await isNamed()) return { ok: false, code: 'EPOCH_ROTATION_REQUIRED', group: label, currentEpoch: epochs.currentEpoch, epoch }
      // Sealed under an epoch a reader's `until` passed before the entry's date (a hidden one: before
      // now), it would reach that reader: the writer keeps it queued and seals it again once it has started
      // the group's next epoch (`epochReaderExpired`)
      const judgedAt = shown ?? this.#now()
      if (await this.#epochOver(log, label, epoch, judgedAt, evaluations) && !await isNamed()) return { ok: false, code: 'EPOCH_EXPIRED', group: label, epoch, reason: `EPOCH_EXPIRED: a reader of ${label}@${epoch} lost read before ${judgedAt}; start the next epoch and seal it again` }
      // Who hides signs as one of the epoch's listed pseudonyms, so holds its key
      if (hidden && !keys.some(([, whole]) => epochs.pseudonyms.get(epoch)?.has(pseudonymHash(whole)) === true)) return refuse('INVALID_SIGNATURE', `ENTRY_PSEUDONYM: its signer is none of the hidden authors of ${label}@${epoch}`)
    }

    // Named senders need write at the entry's date (the authored-order authority fold before
    // it). A key that has not joined is judged by the grants, as replicas judge it from the entry itself
    // (`guestStanding`): on a page open to it its write joins the page (a member's write under its role, no
    // guest budget); where only a topic is open it writes as a guest, within the domain's limits for guests.
    // Either way its execution claims need `decide`.
    let guest: { readonly account: string | null } | undefined
    /** Its author's key has no right here, or is a member's of whose entries too many wait: what comes of it only the programs say, and those run with the voters. */
    let unjudged = false
    /** The member who wrote it for batch programs. */
    let spares: string | null = null
    if (on !== null) {
      if (!await this.#mayVote(log, on, by) && !(on === AUTHORITY_DOMAIN && await this.#saysEarly(log, outer.entry, by))) return refuse('UNAUTHORIZED', `Principal ${by.slice(0, 12)} signs nothing for ${on}`)
    } else if (!hidden) {
      // One that takes another over: its importer writes as a member. The command's author is judged as if it
      // wrote here at that time: a member's write, or a guest's
      const taken = said === null || said.takes === null ? null : writingOf(said), writers = [{ by, entry: said }, ...taken === null ? [] : [{ by: taken.by, entry: taken }]]
      const registers = await this.#registersAt(log, row.at, evaluations)
      // For a batch program: it decides itself who may do what, and whoever hasn't joined says nothing beside it. In a private domain nobody
      // but those who may write there
      const free = said !== null && registers.programsDecide(domain, commandTopics(said)) && !said.notes.some(note => !GUEST_NOTES.has(note.relation))
      for (const writer of writers) {
        if (isJoined(registers, writer.by) && this.#writesIn(log, registers, writer.by, row.at, domain)) {
          // Theirs is kept at once, but not without end: of so many nobody named any
          if (free && writer.entry === said) {
            spares = registers.accountOf(by) ?? by
            if (this.#spared.spent(`${logId}/${domain}`, spares, row.at)) unjudged = true
          }
          continue
        }
        if (free && writer.entry === said) { unjudged = true; continue }
        const standing = writer.entry !== null ? await this.#guestOf(log, registers, domain, writer.entry, batch) : undefined
        if (standing === undefined && await isNamed()) continue
        if (standing === undefined) return refuse('UNAUTHORIZED', `Principal ${writer.by.slice(0, 12)} lacks write capability`)
        if (standing.joins === undefined) guest = standing
      }
      if ((said?.says.length ?? 0) > 0) return refuse('UNAUTHORIZED', 'ENTRY_SAYS: only entries of the authority say anything of the log')
    }

    // A fold may read the content an entry declares, and every reader fetches it from here: so one
    // declaring content the log does not hold in full is refused, never settled (`declaredContent`;
    // a sealed one's declarations stand in clear)
    const absent = await this.#absentContent(logId, contentOf(row))
    if (absent !== null) return this.#contentUnavailable(row.id, absent)

    if (unjudged && !await isNamed()) {
      const notHere = await this.#handOn(log, row, keys, caller)
      if (notHere !== null) return notHere
    }

    // Claims that a guest makes later are not counted: each names a command of the same guest, which was
    if (guest !== undefined && commandTopics(said!).length > 0) {
      const { by: key, parts } = writingOf(said!), refused = this.#countGuest(log, [domain], { key, account: guest.account, bytes: encodeKernelCbor(parts).length })
      if (refused !== null && !await isNamed()) return refused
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
    const wants: string[] = [], pending: PendingEntry = { pendingIndex: batch.size, row, said, keys, wants }
    batch.set(row.copy, pending)
    if (spares !== null && !await isNamed()) this.#spared.note(`${logId}/${domain}`, spares, row.at, row.id)
    if (noted === true) this.#del(EntryKeys.named(logId, domain, row.id))
    if (on !== null && said !== null && this.#hasPrograms(log, on) && await this.#votesNow(log, on, by)) await this.#noteNamed(logId, on, (readVote(said.head, said.parts)?.list ?? []).map(l => bytesToHex(l.copy)), wants)
    if (on !== null && by === this.#voterKey(log).id) await this.#forgot(log, await this.#voterOf(log))
    return pending
  }

  /** Whether some program of `domain` decides itself who may do what (`AuthorityRegisters.programsDecide`). */
  #hasPrograms(log: HostLogState, domain: string): boolean { return log.authority.programsDecide(domain, null) }

  /** Whether `by` settles what comes into `domain` now: it orders there, or votes. */
  async #votesNow(log: HostLogState, domain: string, by: PrincipalId): Promise<boolean> {
    const policy = log.authority.domainFinality.get(domain)?.at(-1)?.verifier.policy
    if (policy === undefined) return false
    if (isSequencePolicy(policy)) return sequenceMembers(policy).some(m => principalOf(m.key) === by)
    const settlement = settlementOf({ policy })
    return settlement !== null && await this.#maySign(log, settlement, by)
  }

  /** Votes or a certificate name these: those that aren't here (`wants`) are taken when somebody brings them, whoever wrote them. */
  async #noteNamed(logId: string, domain: string, ids: readonly string[], wants: string[]): Promise<void> {
    this.#spared.came(`${logId}/${domain}`, ids)
    for (const id of await this.#absentEntries(logId, domain, ids)) { this.#put(EntryKeys.named(logId, domain, id), 1); wants.push(id) }
  }

  /** What was named in `domain` before it came here, and still isn't here. */
  async #wanted(logId: string, domain: string): Promise<{ readonly wants: string[]; readonly came: string[] }> {
    const named = EntryKeys.named(logId, domain, ''), noted: string[] = []
    for await (const row of this.store.iteratePrefix(named, { limit: MAX_WANTED })) noted.push(row.key.slice(named.length))
    const wants = noted.length === 0 ? [] : await this.#absentEntries(logId, domain, noted), wanted = new Set(wants)
    return { wants, came: noted.filter(id => !wanted.has(id)) }
  }

  /** The entries of members for batch programs that nobody named yet, in this service's memory. */
  readonly #spared = new SparedEntries()
  /** What was handed on in this window, by caller ('' for all) and log. */
  readonly #handedOn = new Map<string, { sinceMs: number; entries: number; bytes: number }>()
  /** Callers go by another name to those who judge. */
  readonly #callerSalt = globalThis.crypto.getRandomValues(new Uint8Array(32))

  #mayHandOn(logId: string, caller: string | undefined, bytes: number): boolean {
    const now = this.#now()
    for (const [name, h] of this.#handedOn) if (h.sinceMs <= now - HANDED_ON.windowMs) this.#handedOn.delete(name)
    const counts = (caller === undefined ? [['', HANDED_ON.all] as const] : [['', HANDED_ON.all] as const, [caller, HANDED_ON.each] as const]).map(([who, most]) => {
      const name = `${logId}/${who}`, count = this.#handedOn.get(name) ?? { sinceMs: now, entries: 0, bytes: 0 }
      return { name, count, most }
    })
    if (counts.some(({ count, most }) => count.entries >= most.entries || count.bytes + bytes > most.bytes)) return false
    for (const { name, count } of counts) { count.entries++; count.bytes += bytes; this.#handedOn.set(name, count) }
    return true
  }

  /**
   * An entry of a key without a right, or of a member past `SPARED`, that nobody named yet. This service runs no program, so it can't tell whether anything comes of it, and
   * keeps none on its own account: it hands the entry on to the voters that listen (`takeOffers`), and takes it once one of them names it.
   * Null where the log has this service vote on the domain itself: what it stores is then what it votes for.
   */
  async #handOn(log: HostLogState, row: StoredLogEntry, keys: readonly WholeKey[], caller: string | undefined): Promise<SubmitEntryResult | null> {
    const { logId } = log.genesis, { domain } = row, entry = row.entry!, now = this.#now(), by = bytesToHex(decodeAnyEntry(entry).head.by) as PrincipalId
    if (!this.#mayHandOn(logId, caller, keys.reduce((sum, [, whole]) => sum + whole.length, entry.length))) return { ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: by, bucket: BigInt(Math.floor(now / HANDED_ON.windowMs)) }
    if (await this.#votesNow(log, domain, this.#voterKey(log).id)) return null
    const from = caller === undefined ? null : bytesToHex(sha256Sync(concatBytes(this.#callerSalt, utf8(caller)))).slice(0, 32), offer: EntryOffer = { domain, entry, keys, from }
    let voters = 0
    for (const { key, value } of await this.#scan(EntryKeys.takers(logId, domain))) {
      const { listener, notFrom } = decodeRecord<EntryTaker>(value), taker = key.slice(EntryKeys.takers(logId, domain).length) as PrincipalId
      if (!await this.#votesNow(log, domain, taker)) { this.#del(key); continue }
      if (notFrom.some(([name, untilMs]) => name === from && untilMs > now)) continue
      if (this.#emitSignal(logId, { seq: this.#ring(logId).seq, from: this.identity.id, to: listener, topic: ENTRY_OFFER_SIGNAL, payload: offer, sentAtMs: now })) voters++
      else this.#del(key)
    }
    return { ok: false, code: 'VOTERS_JUDGE', voters, reason: voters === 0 ? 'nobody here can check it now' : `handed on to ${voters} that can check it` }
  }

  /**
   * A voter of a domain asks for the entries of keys without a right there that somebody hands in, each to be judged by it
   * (`ENTRY_OFFER_SIGNAL` on the signal stream of `listener`). Signed by the key that votes. It counts for as long as that stream is there.
   */
  takeOffers(logId: string, request: SignedHostRequest<TakeOffersBody>): Promise<void> {
    return this.#run(async () => {
      const log = await this.#getLog(logId), { domain, listener, notFrom = [] } = request.body, by = idOf(request.signer)
      const asked = await this.#checkRequest(log, request, 'take_offers', null)
      if (!asked.ok || domainRecordOf(log.authority.began, domain) === undefined || !await this.#votesNow(log, domain, by) || !isPrincipalId(listener) || !await this.#canUseSignals(log, listener, 'signal_poll')) throw new Error('OFFERS_UNAUTHORIZED')
      if (!Array.isArray(notFrom) || notFrom.length > MAX_NOT_FROM || !notFrom.every(n => Array.isArray(n) && typeof n[0] === 'string' && n[0].length <= 64 && Number.isSafeInteger(n[1]))) throw new Error('OFFERS_INVALID')
      this.#put(EntryKeys.takers(logId, domain) + by, { listener, notFrom } satisfies EntryTaker)
      if (request.body.opened !== true) return
      this.#appended.add(logId)
      this.#announce(logId).voters = true
    })
  }

  getLatestCheckpoint(logId: string, domain: string, options?: LogReader): Promise<PublishedCheckpoint | null> {
    return this.#run(async () => {
      await this.#checkDomainRead(await this.#getLog(logId), domain, options?.reader)
      const checkpoint = await this.#get<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
      return checkpoint === null ? null : { ...checkpoint, state: (await this.#get<readonly string[]>(LogStoreKeys.contentNames(logId, contentNamer.state(domain))))?.[0] ?? null }
    })
  }

  /** `checkpoint` if whoever starts today takes it: they know the log's last step, and take no root under an earlier one. */
  #standing({ authority }: HostLogState, checkpoint: LogCheckpoint | null): LogCheckpoint | null {
    return checkpoint !== null && sameStep(rootNamed(checkpoint.votes)!.under, authority.signers.step) ? checkpoint : null
  }

  /**
   * Keep a checkpoint of a domain's final state, signed by enough of those who sign for the log: whoever holds their votes brings it whole.
   * The request comes from one of them, or from who may `anchor` the domain: what stands beside the root isn't signed, and somebody else
   * could spoil it. The service can't tell whether the cut is final, and no reader asks it to: they check the signatures, and what is there against the root.
   */
  publishCheckpoint(logId: string, request: SignedHostRequest<PublishedCheckpoint>): Promise<BootCheckpoint> {
    return this.#run(async () => {
      const log = await this.#getLog(logId, idOf(request.signer)), { domain, throughMs, before, votes, state, bundle, picture } = request.body
      if (this.#isStranger(log, idOf(request.signer))) throw new Error('CHECKPOINT_UNAUTHORIZED')
      if (log.authority.began.get(domain) === undefined) throw new Error(`UNKNOWN_DOMAIN:${String(domain)}`)
      const asked = await this.#checkRequest(log, request, 'publish_checkpoint', null)
      if (!asked.ok) throw new Error(`CHECKPOINT_UNAUTHORIZED:${asked.reason}`)
      const signers = signersOf(logId, log.authority), purpose = rootsList(signers.lists, domain), list = signers.lists.get(purpose)!, by = idOf(request.signer)
      if (!Object.hasOwn(list.signers, by) && !isLogHost(log.authority.hosts, by) && !capable(authorityGenesisOf(log.genesis), log.authority, asked.signerHex, 'anchor', domain === AUTHORITY_DOMAIN ? PAGE : topicTarget(domain), this.#now())) throw new Error('CHECKPOINT_UNAUTHORIZED')
      if (bundle !== undefined) {
        const roots: unknown = bundle.roots, refs: unknown = bundle.refs, along: readonly unknown[] = [bundle.first ?? [], bundle.programs ?? []]
        if (!Array.isArray(roots) || !Array.isArray(refs) || roots.length === 0 || roots.length > 256 || refs.length !== roots.length
          || roots.some(r => typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r)) || JSON.stringify(refs).length > 256 * 1024
          || !along.every(names => Array.isArray(names) && names.length <= NAMED_PARTS && names.every(name => typeof name === 'string' && /^[0-9a-f]{64}$/u.test(name)))) {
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
      if (named === null || !Number.isSafeInteger(throughMs) || throughMs > named.cut.throughMs || named.cut.throughMs > this.#now() + this.#maxFutureSkewMs(log, domain)) throw new Error('CHECKPOINT_VOTES_INVALID')
      if (state !== null && ((await this.#get<ContentMark>(LogStoreKeys.content(logId, state)))?.[0] ?? 0) < ContentState.WHOLE) throw new Error('CHECKPOINT_STATE_UNKNOWN: put the state first')
      // Their keys are here: each of these signers has given its vote before the root counted
      const { picture: made } = checkRoot(signers, domain, votes, await this.#keysOfShown(logId, votes))
      if (picture !== undefined) {
        const root = contentRootOf(picture)
        if (made === null || root !== bytesToHex(made)) throw new Error('CHECKPOINT_PICTURE_INVALID')
        if (((await this.#get<ContentMark>(LogStoreKeys.content(logId, root)))?.[0] ?? 0) === ContentState.NONE) throw new Error('CHECKPOINT_PICTURE_UNKNOWN: put the picture as content first')
      }
      const cp: LogCheckpoint = { domain, throughMs, before, votes, ...(bundle ? { bundle } : {}), ...(picture ? { picture } : {}) }
      const key = EntryKeys.checkpoint(logId, domain), prev = await this.#get<LogCheckpoint>(key)
      // Its state stays too, for who reads the past from there; the programs do by the bindings that name them
      const names = [...bundle?.roots ?? [], ...(cp.picture === undefined ? [] : [contentRootOf(cp.picture)]), ...(state === null ? [] : [state])]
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
        if (this.#autoVote && domain !== AUTHORITY_DOMAIN && isOpen(log.authority.began, domain) && state !== null) {
          this.#deliverPublicOutboxSoon(logId)
        }
      }
      return cp
    })
  }

  /**
   * Deliver pending `public → public` sibling-domain outbox rows directly from published public checkpoints
   * without running any reducer or holding any private keys (`docs/CROSS_DOMAIN.md §2.3`).
   */
  async deliverPublicOutbox(logId: string): Promise<number> {
    await preloadStateTree()
    return this.#run(async () => {
      const log = await this.#findLog(logId)
      if (log === null) return 0
      const openPublicTree = async (domain: string): Promise<{ readonly cp: LogCheckpoint; readonly root: Uint8Array; readonly parts: ReturnType<typeof stateParts>; readonly tree: PartsTree; readonly readAt: (path: Path, mode?: 'whole' | 'keys') => Promise<unknown>; readonly prove: (paths: readonly Path[]) => Promise<Uint8Array> } | null> => {
        if (!isOpen(log.authority.began, domain)) return null
        const cp = await this.#get<LogCheckpoint>(EntryKeys.checkpoint(logId, domain))
        if (cp === null || this.#standing(log, cp) === null) return null
        const stateHash = (await this.#get<readonly string[]>(LogStoreKeys.contentNames(logId, contentNamer.state(domain))))?.[0] ?? null
        const named = rootNamed(cp.votes)
        if (stateHash === null || named === null) return null
        const root = hexToBytes(named.stateRoot)
        const parts = stateParts(undefined, true)
        const links = new Map<string, readonly { readonly hash: string }[]>()
        const tops = new Map<string, string>([[named.stateRoot, stateHash]])
        const loaded = new Set<string>()
        const fetchDigest = async (digest: Uint8Array): Promise<boolean> => {
          const hex = bytesToHex(digest)
          if (loaded.has(hex)) return true
          const loc = parts.placeOf(digest)
          const hash = loc === null ? tops.get(hex) : links.get(bytesToHex(loc.node))?.[loc.at]?.hash
          if (hash === undefined) return false
          const raw = await this.#cas.getRaw(hash, 'public')
          if (raw === null) return false
          const node = decodeCasNode(raw)
          const sp = decodeStateNode(node)
          if (sp === null) return false
          parts.load(digest, sp.bytes)
          links.set(hex, sp.links)
          loaded.add(hex)
          return true
        }
        const tree = parts.open(root)
        const readAt = async (path: Path, mode: 'whole' | 'keys' = 'whole'): Promise<unknown> => {
          for (;;) {
            const ans = parts[mode](tree, path)
            if (ans.found === false) return null
            if (ans.found === 'value') return ans.value
            for (const d of ans.digests) {
              if (!await fetchDigest(d)) return null
            }
          }
        }
        const prove = async (paths: readonly Path[]): Promise<Uint8Array> => {
          for (;;) {
            const ans = parts.proofOf(tree, paths)
            if ('found' in ans) {
              if (!await fetchDigest(ans.digest)) throw new Error('PUBLIC_OUTBOX_NODE_MISSING')
              continue
            }
            return ans
          }
        }
        return { cp, root, parts, tree, readAt, prove }
      }

      let delivered = 0
      const logBytes = hexToBytes(logId)
      const targetTrees = new Map<string, Awaited<ReturnType<typeof openPublicTree>>>()
      const getTargetTree = async (domain: string) => {
        if (!targetTrees.has(domain)) targetTrees.set(domain, await openPublicTree(domain))
        return targetTrees.get(domain)!
      }

      try {
        for (const spec of log.authority.began.records) {
          const sourceDomain = spec.domain
          const src = await openPublicTree(sourceDomain)
          if (src === null) continue
          try {
            const receivers = await src.readAt(['out'], 'keys') as string[] | null
            if (!Array.isArray(receivers) || receivers.length === 0) continue

            for (const receiverKey of receivers) {
              const target = parseOutboxReceiverKey(receiverKey)
              if (target === null || target.logId !== undefined) continue
              const targetSpec = domainRecordOf(log.authority.began, target.domain)
              if (targetSpec === undefined || !isOpen(log.authority.began, target.domain)) continue
              if (!capable(authorityGenesisOf(log.genesis), log.authority, this.identity.id, 'write', `topic:${target.topic}`, this.#now())) continue

              const ids = await src.readAt(['out', receiverKey], 'keys') as string[] | null
              if (!Array.isArray(ids) || ids.length === 0) continue

              const dst = await getTargetTree(target.domain)
              const pending: Array<{ readonly id: string; readonly source: string; readonly payload: unknown; readonly entry: unknown; readonly ends: number | null }> = []
              for (const id of ids) {
                const source = await src.readAt(['out', receiverKey, id, 'source'])
                const payload = await src.readAt(['out', receiverKey, id, 'payload'])
                const rawEntry = await src.readAt(['out', receiverKey, id, 'entry'], 'whole')
                const ends = await src.readAt(['out', receiverKey, id, 'ends'])
                const entry = rawEntry instanceof Uint8Array ? bytesToHex(rawEntry) : (rawEntry ?? '')
                if (typeof source !== 'string') continue
                const endsMs = typeof ends === 'number' ? ends : null
                if (dst !== null) {
                  const mName = markName({
                    place: `${logId}/${sourceDomain}`,
                    mark: onceMark(['topic', target.topic], { log: logBytes, domain: sourceDomain, map: ['out', receiverKey], key: id }),
                    ends: endsMs,
                  })
                  const existing = await dst.readAt(['once', ...markPath(mName)])
                  if (existing !== null && existing !== undefined) continue
                }
                pending.push({ id, source, payload, entry, ends: endsMs })
              }
              if (pending.length === 0) continue

              const voteKeys = await this.#keysOfShown(logId, src.cp.votes)
              const word = selfWordValues(src.cp.votes)
              for (let i = 0; i < pending.length; i += MAX_OUTBOX_DELIVER_BATCH) {
                const chunk = pending.slice(i, i + MAX_OUTBOX_DELIVER_BATCH)
                const rows: Array<{ readonly path: Path; readonly taker: Path | null }> = []
                const proofPaths: Path[] = []
                for (const row of chunk) {
                  const basePath: Path = ['out', receiverKey, row.id]
                  rows.push({ path: basePath, taker: ['topic', target.topic] })
                  rows.push({ path: [...basePath, 'source'], taker: null })
                  rows.push({ path: [...basePath, 'head'], taker: null })
                  proofPaths.push(basePath, [...basePath, 'ends'], [...basePath, 'source'], [...basePath, 'head'])
                }
                const proof = await src.prove(proofPaths)
                const shown: ShownRows = { of: ['self', sourceDomain], root: src.root, word, rows, proof }
                const [signed] = signDrafts(this.identity, [{
                  log: logBytes,
                  domain: target.domain,
                  at: this.#now() + i,
                  commands: [{ topic: target.topic, command: APPLY_OUTBOX, input: { items: chunk.map(r => ({ id: r.id, source: r.source, payload: r.payload, entry: r.entry })) } }],
                  shown: [shown],
                }])
                const keys: WholeKey[] = [[KEY_SCHEME, this.identity.publicKey]]
                for (const v of src.cp.votes) {
                  const k = voteKeys(v.head.by)
                  if (k !== null) keys.push([KEY_SCHEME, k])
                }
                const [res] = await this.#submitEntries(logId, target.domain, [{ entry: encodeEntry(signed!), keys }], [this.identity.id])
                if (res?.ok) delivered += chunk.length
              }
            }
          } finally {
            src.parts.release(src.tree)
            src.parts.close()
          }
        }
      } finally {
        for (const dst of targetTrees.values()) {
          if (dst !== null) {
            dst.parts.release(dst.tree)
            dst.parts.close()
          }
        }
      }
      return delivered
    })
  }

  #deliverPublicOutboxSoon(logId: string): void {
    const run = (): void => { void this.deliverPublicOutbox(logId).catch(() => { perfCount('service.outbox.failed') }) }
    const first = this.#logs.get(logId)?.authority.hosts?.find(h => h.keeps === 'all')
    if (first === undefined || first.key === this.identity.id) queueMicrotask(run)
    else { const timer = setTimeout(run, OTHER_HOST_TELLS_MS); (timer as { unref?: () => void }).unref?.() }
  }

  /** Check a read of `domain`: open to anybody (`isOpen`), or a signed `read` request by a reader of the log. */
  async #checkDomainRead(log: HostLogState, domain: string, reader: SignedHostRequest<null> | undefined): Promise<DomainRecord> {
    const spec = domainRecordOf(log.authority.began, domain)
    if (spec === undefined ? !isOpen(log.genesis) : !isOpen(log.authority.began, domain)) {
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
      readonly boxesAfter?: string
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
    const entries = rest(page.entries), { rows: votesLeft, signed } = votesTogether(rest(votes.entries))
    const keys = await this.#keysBesides(log, [{ after: cursor, rows: entries }, { after: options?.votesAfter, rows: signed }])
    // Where batches settle, the answer about certificates says it (`certificatesAfter`)
    const { wants } = this.#hasPrograms(log, domain) && this.#laneSegmentsOf(log, domain) === null ? await this.#wanted(log.genesis.logId, domain) : { wants: [] }, lacks = wants.length > 0 ? { wants } : {}
    const boxes = options?.boxesAfter === undefined ? null : await this.#boxPage(log, options.boxesAfter)
    if (boxes !== null) return { entries, votes: votesLeft, keys, lockboxes: boxes.lockboxes, nextBoxes: boxes.next, more: page.more || votes.more || boxes.more, next: page.next, nextVotes: votes.next, ...lacks, ...(log.restored ? { restored: log.store } : {}), ...sinceOf(log, domain) }
    return { entries, votes: votesLeft, keys, more: page.more || votes.more, next: page.next, nextVotes: votes.next, ...lacks, ...(log.restored ? { restored: log.store } : {}), ...(readUpTo(log, cursor) === '' ? sinceOf(log, domain) : {}) }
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
      /** For another host of the log: the cursor of its lockboxes (`nextBoxes` of the last page), '' from the first; absent: none are given. */
      readonly boxesAfter?: string
      /** Copies the asker handed in itself, at most `PULL_HAVE_MAX`: of these the page has the row, without `entry`. */
      readonly have?: readonly string[]
      readonly limit?: number
    },
  ): Promise<PullAfterResponse> {
    if (options?.reader === undefined) {
      return (async () => {
        await this.#awaitCommitted()
        let log = this.#logs.get(logId)
        if (log === undefined || log.state !== 'open') log = await this.#run(() => this.#getLog(logId))
        await this.#checkDomainRead(log, domain, undefined)
        return this.#pullAfterPage(log, domain, cursor, options, true)
      })()
    }
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      await this.#checkDomainRead(log, domain, options?.reader)
      if (options?.boxesAfter !== undefined) {
        const asked = await this.#checkRequest(log, options.reader!, 'read', null)
        if (!asked.ok || !isLogHost(log.authority.hosts, asked.signerHex)) throw new Error('PULL_UNAUTHORIZED')
      }
      return this.#pullAfterPage(log, domain, cursor, options, false)
    })
  }

  /**
   * Of the domains in `reached`, those where a pull would bring something, or where it can't be said: one request, where asking each domain
   * takes one for each.
   */
  newsSince(logId: string, reached: Readonly<Record<string, DomainReached>>, options?: LogReader): Promise<readonly string[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId), domains = Object.entries(reached)
      if (domains.length > PULL_PAGE_ENTRIES) throw new Error(`NEWS_DOMAINS_INVALID: at most ${PULL_PAGE_ENTRIES} domains`)
      if (domains.some(([, at]: [string, Partial<DomainReached> | null]) => typeof at?.entries !== 'string' || typeof at.votes !== 'string')) throw new Error('PULL_CURSOR_INVALID')
      // Whoever pulls learns that too
      if (log.restored) return domains.map(([domain]) => domain)
      const checked = options?.reader === undefined ? null : await this.#checkRequest(log, options.reader, 'read', 'read'), reads = checked?.ok === true
      // Whose clock is wrong hears the time, as from a pull
      if (checked?.ok === false && checked.reason.startsWith('REQUEST_STALE:')) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      const news = await Promise.all(domains.map(async ([domain, { entries, votes, head }]) => {
        if (domainRecordOf(log.authority.began, domain) === undefined || (!reads && !isOpen(log.authority.began, domain))) return true
        if ((await this.#entryPage(log, domain, entries, 1)).entries.length > 0 || (await this.#votePage(log, domain, votes, 1, false)).entries.length > 0) return true
        if (this.#laneSegmentsOf(log, domain) !== null) {
          if ((await this.#get<CertificateTip>(EntryKeys.certificateTip(logId, domain)))?.head !== head) return true
          if ((await this.#scan(EntryKeys.contested(logId, domain))).length > 0) return true
        } else if (!this.#hasPrograms(log, domain)) return false
        return (await this.#wanted(logId, domain)).wants.length > 0
      }))
      return domains.flatMap(([domain], i) => news[i] ? [domain] : [])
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
  putCertificates(logId: string, domain: string, certificates: readonly PackedCertificate[]): Promise<{ readonly accepted: number; readonly lacks: number | null; readonly wants: readonly string[]; readonly rejected: readonly { readonly index: number; readonly reason: string }[] }> {
    return this.#run(async () => {
      if (!Array.isArray(certificates) || certificates.length > PUT_CERTIFICATES_BATCH) throw new Error(`CERTIFICATES_BATCH_INVALID: at most ${PUT_CERTIFICATES_BATCH} certificates`)
      const log = await this.#getLog(logId)
      const segments = this.#laneSegmentsOf(log, domain)
      const telling = isOpen(log.genesis)
      if (segments === null && telling) throw new Error(`DOMAIN_LANE_AUTHORED: ${domain} settles no batches`)
      const accepted: PackedCertificate[] = []
      const rejected: { index: number; reason: string }[] = [], wants: string[] = []
      for (const [index, packed] of (certificates as readonly PackedCertificate[]).entries()) {
        const reason = segments === null ? 'CERTIFICATE_UNVERIFIED' : await this.#putCertificate(log, domain, segments, packed, wants)
        if (reason === null) accepted.push(packed)
        // Anybody may bring one, so of a private log the answer tells nothing but that
        else rejected.push({ index, reason: telling ? reason : 'CERTIFICATE_UNVERIFIED' })
      }
      let lacks: number | null = null
      for (const { height, prev } of accepted) {
        if (height > 1 && height - 1 < (lacks ?? height) && (await this.#getBytes(EntryKeys.certificate(logId, domain, height - 1, prev))) === null) lacks = height - 1
      }
      return { accepted: accepted.length, rejected, lacks, wants: wants.slice(0, MAX_WANTED) }
    })
  }

  /** Those of `ids`, entries of `domain`, that aren't here. */
  async #absentEntries(logId: string, domain: string, ids: readonly string[]): Promise<string[]> {
    const found = await this.#getMany<string>(ids.map(id => LogStoreKeys.fact(logId, domain, id)))
    const left = ids.filter((_, i) => found[i] === null), isHere = await Promise.all(left.map(async id => (await this.#stored(logId, domain, id)).length > 0))
    return left.filter((_, i) => !isHere[i])
  }

  /** Null where the domain settles no batches, or there is none of this name. */
  #laneSegmentsOf(log: HostLogState, domain: string): readonly LaneSegment[] | null {
    const segments = laneSegments(log.authority.domainFinality.get(domain) ?? [])
    return segments.some(s => s.lane === 'settled-sequence') ? segments : null
  }

  async #putCertificate(log: HostLogState, domain: string, segments: readonly LaneSegment[], packed: PackedCertificate, wants: string[]): Promise<string | null> {
    const { logId } = log.genesis
    let c: SequenceCertificate
    try { c = unpackCertificate(logId, domain, packed) } catch { return 'CERTIFICATE_INVALID' }
    const { height, prev, step } = c.batch, digest = sequenceBatchDigest(logId, domain, c.batch)
    const key = EntryKeys.certificate(logId, domain, height, digest)
    if ((await this.#getBytes(key)) !== null) return null
    const lanes = new SessionLanes({ logId, onReady: () => undefined, loadBody: ref => this.#verifierBody(ref) })
    const rules = domain === AUTHORITY_DOMAIN ? await this.#rulesOf(log) : undefined
    const bindings = rules?.bindings() ?? lanes.bindings(segments, (name, position) => registryAt(log.authority, name, Math.max(position, GENESIS_POSITION)))
    const skew = Math.max(0, ...bindings.map(b => b.policy.maxFutureSkewMs))
    if (c.batch.atMs > this.#now() + skew) return 'CERTIFICATE_FROM_FUTURE'
    // The verifier alone says whose certificate it is: the service holds no rule of its own
    if ((await lanes.runtime.take(c, bindings)) !== 'added') return 'CERTIFICATE_UNVERIFIED'
    if (!(await this.#noteCertificate(EntryKeys.certificateSlot(logId, domain, step.hash, height), logId, domain, key))) return 'CERTIFICATE_HEIGHT_FULL'
    this.#put(key, packCertificate(c))
    await this.#noteNamed(logId, domain, c.batch.ids, wants)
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
    if (rules !== undefined) await this.#addAuthority(log, [], c)
    this.#appended.add(logId)
    const announced = this.#announce(logId)
    announced.votes = true
    announced.domains?.add(domain)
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
      const { wants, came } = await this.#wanted(logId, domain)
      for (const id of came) this.#del(EntryKeys.named(logId, domain, id))
      const tip = await this.#get<CertificateTip>(EntryKeys.certificateTip(logId, domain))
      return { certificates, evidence, more, wants, tip: tip === null ? null : { height: tip.height, head: tip.head } }
    })
  }

  /**
   * The settlement policies of every binding `domain` ever had, latest first. Not the latest alone: the
   * voters a rotation replaces still close what lies before it, and replicas may refuse the
   * rotation itself as late, which this service does not judge.
   */
  #policiesOf(log: HostLogState, domain: string): readonly ResolvedSettlement[] {
    return (log.authority.domainFinality.get(domain) ?? []).flatMap(b => settlementOf(b.verifier) ?? []).reverse()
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
    if (policy.roles.length === 0 && policy.oneLiarIn === null) return false
    const fold = await this.#authorityFold(log)
    const known = fold.signers.get(signer)
    if (known !== undefined) return known
    const genesis = authorityGenesisOf(log.genesis)
    // Where members vote while they are there, whoever may do so says that they are
    const holds = (r: AuthorityRegisters) => policy.oneLiarIn !== null ? capable(genesis, r, signer, 'anchor', PAGE) : signsAs(genesis, r, signer, policy.roles)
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
    return signers.by.includes(id) || [...signerLists.values()].some(list => id in list.signers)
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
      const votes = votesRecord(domainRecordOf(log.authority.began, domain)!), last = await voter.journal.last(domain, 'entry')
      const held = async (id: string | null) => (id === null ? !known || (await this.#ownVotes(genesis, domain, [key])).length === 0 : await this.#storedCopy(genesis.logId, votes.domain, id) !== null)
      if (await held(last?.id ?? null)) continue
      const read = last === null ? null : entryRow(genesis.logId, votes, last.bytes), entry = last === null ? null : decodeEntry(last.bytes), said = read === null ? null : voteOf({ ...entry!, id: read.outer.id })
      if (said === null || !await held(said.after)) { await this.#forgot(log, voter); continue }
      const duty = await this.#dutyOf(log, domain, key)
      await this.#storeEntry(genesis.logId, { row: read!.row, said: null, keys: [[KEY_SCHEME, key.publicKey]] }, this.#maxFutureSkewMs(log, domain))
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
    const duty: VoteDuty = { ...NO_DUTY, by: key.id, closed: votes.reduce((at, v) => Math.max(at, v.closed ?? -1), -1), sinceMs: this.#now() }
    // From now on it counts, whether or not it has anything to say yet
    this.#put(EntryKeys.duty(genesis.logId, domain), duty)
    return duty
  }

  /** Whether this service has something to sign for the log: any of its domains, or perhaps the days of a change of who signs. */
  #signsFor(log: HostLogState): boolean {
    return log.authority.signersAsks.size > 0 || log.authority.began.all.map(d => d.domain).some(d => this.#dutyPolicy(log, d) !== null)
  }

  /**
   * Entries came that this service may owe a vote for. It looks once that is due (`quietMs`), so many of them cost one look, and at once where a
   * calendar says when to vote. When is kept with the entry: a service that stops before then still owes it.
   */
  async #cameNow(log: HostLogState): Promise<void> {
    if (!this.#signsFor(log)) return
    const { logId } = log.genesis, now = this.#now()
    const came = this.#came.get(logId), domains = this.#votedDomains(log)
    this.#came.set(logId, { fromMs: came?.fromMs ?? now, untilMs: now })
    if (came === undefined) await this.#voteBy(logId, log.authority.signersAsks.size > 0 || domains.some(d => d.topics !== null) ? now : now + Math.min(...domains.flatMap(d => d.signs?.quietMs ?? [])))
  }

  /** `vote` runs at `at` at the latest. */
  async #voteBy(logId: string, at: number): Promise<void> {
    const due = await this.#get<number>(EntryKeys.nextVote(logId))
    if (due !== null && due <= at) return
    this.#put(EntryKeys.nextVote(logId), at)
    this.#scheduleVote(logId, at - this.#now())
  }

  /** Run the voting duty of a log this service votes in, after `delayMs` (an earlier run wins). */
  #scheduleVote(logId: string, delayMs: number): void {
    if (!this.#autoVote) return
    const log = this.#logs.get(logId)
    if (log === undefined || log.state !== 'open' || !this.#signsFor(log)) return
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
    if (!this.#autoVote) return
    const tell = (logId: string): void => { void this.tell(logId).catch(() => { perfCount('service.news.failed') }) }
    for (const logId of logs) {
      // The first host of a log tells it. Another one looks a little later, and finds nothing left to say unless that one is away
      const first = this.#logs.get(logId)?.authority.hosts?.find(h => h.keeps === 'all')
      if (first === undefined || first.key === this.identity.id) queueMicrotask(() => { tell(logId) })
      else { const timer = setTimeout(() => { tell(logId) }, OTHER_HOST_TELLS_MS); (timer as { unref?: () => void }).unref?.() }
    }
  }

  #wakeVote(logId: string, delayMs: number): void {
    this.#voteDue.in(logId, delayMs, () => { void this.vote(logId).catch(() => undefined) })
  }

  /**
   * This service's duty as a voter (only in domains whose policy names its key): list the entries it
   * holds and has not listed, and close the time it has known the entries of, when `voteDueAt` says so. The authority is
   * closed past the entries of all the log's domains, since none is final further than it. Runs by itself after writes unless `autoVote` is off; given no log, it runs for every
   * log loaded. Returns the votes it gave; `nextVoteAt` then says when to run it again.
   */
  vote(logId?: string): Promise<readonly ServiceVote[]> {
    return this.#run(async () => {
      const given: ServiceVote[] = []
      const logs = logId !== undefined ? [logId] : [...this.#logs.keys()]
      for (const id of logs) await this.#voteNow(await this.#getLog(id), given)
      return given
    })
  }

  async #voteNow(log: HostLogState, given: ServiceVote[]): Promise<void> {
    const { logId } = log.genesis, nextAt = await this.#voteIn(log, given)
    // Kept with the log: a host may build a service for one call
    if ((await this.#get<number>(EntryKeys.nextVote(logId))) !== nextAt) {
      if (nextAt === null) this.#del(EntryKeys.nextVote(logId)); else this.#put(EntryKeys.nextVote(logId), nextAt)
    }
    if (nextAt !== null) {
      const delay = nextAt - this.#now()
      queueMicrotask(() => this.#scheduleVote(logId, delay))
    }
  }

  /**
   * Before entries are taken: where a deadline has passed and this service hasn't closed it yet, because it was away, it does so first. Else it would take one dated before it that
   * was written after. Only the first entry after a vote looks, which reads that date anyway.
   */
  async #closeDeadlines(log: HostLogState): Promise<void> {
    const { logId } = log.genesis, now = this.#now()
    if (this.#came.has(logId) || !this.#signsFor(log)) return
    const owed = await this.#get<number>(EntryKeys.nextVote(logId))
    if (owed === null || owed > now) return
    const duties = await Promise.all(this.#votedDomains(log).map(d => this.#get<VoteDuty>(EntryKeys.duty(logId, d.domain))))
    if (duties.some(duty => duty?.due !== undefined && duty.due < now)) await this.#voteNow(log, [])
  }

  /** What this service owes as a voter of `log` now, and when it next owes something (null: nothing is). */
  async #voteIn(log: HostLogState, given: ServiceVote[]): Promise<number | null> {
    const logId = log.genesis.logId, domains = this.#votedDomains(log), now = this.#now()
    if (domains.length === 0 && log.authority.signersAsks.size === 0) return null
    const voter = await this.#voterOf(log)
    if (voter.journal.lost) { await this.#askForKey(log, voter); return null }
    let nextAt = (await this.#countDays(log, voter)) ?? Number.POSITIVE_INFINITY
    // Marks last until every vote that has to pass them has
    const waitMs = Math.max(0, ...domains.map(d => d.signs === null ? 0 : Math.max(d.signs.quietMs, d.signs.intervalMs)))
    const came = this.#came.get(logId) ?? { fromMs: now, untilMs: now }
    const held = await Promise.all(domains.map(async d => ({ ...d, before: await this.#dutyOf(log, d.domain, voter.key) })))
    const voting = new Set(domains.flatMap(d => this.#policiesOf(log, d.domain).flatMap(p => p.roles)))
    const turns: number[] = [], seen = [] as (VotedDomain & { readonly before: VoteDuty; duty: VoteDuty; readonly told: ToldDeadlines | null; readonly deadlines: readonly OpenDate[] })[]
    for (const d of held) {
      const read = await this.#seeDates(log, d, d.before, waitMs, came, voting)
      if (read.more) nextAt = now
      const { due } = read.duty, told = due !== undefined && due <= now ? await this.#get<ToldDeadlines>(EntryKeys.deadlines(logId, d.domain)) : null
      const deadlines = told !== null ? deadlineDates(told.kept.map(([t]) => t), told.manyUntilMs, Number.NEGATIVE_INFINITY, now) : due === undefined ? [] : deadlineDates([due], undefined, Number.NEGATIVE_INFINITY, now)
      seen.push({ ...d, duty: read.duty, told, deadlines })
      if (read.turns.length > 0) turns.push(...read.turns)
    }
    for (const d of seen) if (d.domain !== AUTHORITY_DOMAIN && turns.length > 0) d.duty = { ...d.duty, open: markDates(d.duty.open, turns, waitMs, now, came) }
    this.#came.delete(logId)
    const authority = seen.find(d => d.domain === AUTHORITY_DOMAIN)
    for (const d of seen) if (d.signs !== null) {
      const voted = await this.#voteOn(log, voter, d.domain, d.signs, d.duty, d === authority ? seen : [d], given)
      d.duty = voted.duty
      nextAt = Math.min(nextAt, voted.nextAt ?? Number.POSITIVE_INFINITY)
    }
    for (const d of seen) {
      const closed = Math.min(...[d, ...authority === undefined ? [] : [authority]].flatMap(({ signs, duty }) => signs === null ? [] : [duty.closed]))
      if (d.told !== null && d.duty.due! <= closed) d.duty = this.#deadlinesLeft(logId, d.domain, d.duty, d.told, closed)
      const duty = { ...d.duty, open: d.duty.open.some(([t]) => t <= closed) ? d.duty.open.filter(([t]) => t > closed) : d.duty.open, asked: d.duty.asked.some(t => t <= closed) ? d.duty.asked.filter(t => t > closed) : d.duty.asked }
      if ((Object.keys(duty) as (keyof VoteDuty)[]).some(name => duty[name] !== d.before[name])) this.#put(EntryKeys.duty(logId, d.domain), duty satisfies VoteDuty)
    }
    return Number.isFinite(nextAt) ? nextAt : null
  }

  /** Keep what `closed` leaves of a domain's deadlines, and in its duty the next of them. */
  #deadlinesLeft(logId: string, domain: string, { due: _due, ...duty }: VoteDuty, told: ToldDeadlines, closed: number): VoteDuty {
    const kept = told.kept.filter(([t]) => t > closed), many = told.manyUntilMs !== undefined && told.manyUntilMs > closed ? { manyUntilMs: told.manyUntilMs } : {}
    if (kept.length === 0 && many.manyUntilMs === undefined) { this.#del(EntryKeys.deadlines(logId, domain)); return duty }
    this.#put(EntryKeys.deadlines(logId, domain), { kept, ...many } satisfies ToldDeadlines)
    return { ...duty, due: deadlineDates(kept.map(([t]) => t), many.manyUntilMs, closed, this.#now())[0]!.t }
  }

  /**
   * When `vote` has to run for `logId` next (service clock), or null: nothing is owed. A write, and whoever waits for one (`askClosing`), brings it forward. For a host that turned `autoVote` off and wakes itself.
   */
  nextVoteAt(logId: string): Promise<number | null> {
    return this.#run(() => this.#get<number>(EntryKeys.nextVote(logId)))
  }

  /** The log's domains whose writes this service's votes must close: none when it votes on no domain. */
  #votedDomains(log: HostLogState): readonly VotedDomain[] {
    const domains = log.authority.began.all.map(d => d.domain).flatMap((domain): VotedDomain[] => {
      const policies = this.#policiesOf(log, domain), topics = policies.find(p => p.closingEveryMs !== null) ?? null
      const signs = topics === null ? this.#dutyPolicy(log, domain) : null, ordered = isSequencePolicy(domainFinalityAt(log.authority, domain, Number.MAX_SAFE_INTEGER)?.policy)
      return ordered || policies.length > 0 ? [{ domain, signs, topics }] : []
    })
    return domains.some(d => d.signs !== null) ? domains : []
  }

  /** Note the dates of the entries that came to `domain` since the last run. `turns`: those of the authority that every domain is closed past (`turnsPage`). The first run on a log that others had written to for long takes it in parts. */
  async #seeDates(log: HostLogState, { domain, topics }: VotedDomain, duty: VoteDuty, waitMs: number, came: Came, voting: ReadonlySet<string>): Promise<{ readonly duty: VoteDuty; readonly more: boolean; readonly turns: readonly number[] }> {
    const now = this.#now(), prefix = EntryKeys.entries(log.genesis.logId, domain), after = prefix + duty.seen.slice(1), skew = this.#maxFutureSkewMs(log, domain)
    let { seen } = duty, read = 0, more = false
    const times: number[] = [], turns: number[] = []
    for await (const row of this.store.iteratePrefix(prefix, { after })) {
      if (row.key <= after) continue
      if (++read > SEEN_RUN_ENTRIES) { more = true; break }
      const stored = decodeRecord<StoredLogEntry>(row.value), at = shownAuthorTime(stored)
      if (domain === AUTHORITY_DOMAIN && stored.entry !== undefined && turnsPage(readEntry(decodeEntry(stored.entry)), voting, log.authority)) turns.push(at!)
      // One that hides its date is closed past like one dated a moment later (so far clocks differ anyway), and again once it can't be dated ahead any more
      const dates = at === null ? [came.untilMs + CLOCK_NOISE_MS, came.untilMs + skew] : [at]
      times.push(...(topics === null ? dates : dates.flatMap(t => settlingTimes(topics, log.genesis.createdAtMs, t))))
      seen = `s${row.key.slice(prefix.length)}`
    }
    return { duty: read === 0 ? duty : { ...duty, seen, open: markDates(duty.open, times, waitMs, now, came) }, more, turns }
  }

  readonly #askBudgets = new Map<string, AskBudget>()
  #askBudget(logId: string): AskBudget {
    let budget = this.#askBudgets.get(logId)
    if (budget === undefined) this.#askBudgets.set(logId, budget = new AskBudget())
    return budget
  }
  /**
   * Somebody waits until `times` are closed. For those that have come this service votes soon where it is a voter, and tells the others who listen
   * (`LogChangeNotice.asked`), as often as entries come and a little more (`AskBudget`). A time to come is a deadline: it closes past that once it has passed, also when nobody is
   * there any more (`keepDeadlines`). It closes past each also where nothing is dated there. Only who may write in the domain can ask, and for the authority who may read the log, which whoever orders a domain waits for. Anything else is dropped, and nobody is told.
   */
  askClosing(logId: string, request: SignedHostRequest<{ readonly domain: string; readonly times: readonly number[] }>): Promise<void> {
    return this.#run(async () => {
      const log = await this.#getLog(logId), { domain } = request.body, times: unknown = request.body.times, now = this.#now()
      if (!(await this.#checkRequest(log, request, 'ask_closing', null)).ok || !isTimes(times) || times.length === 0 || times.length > DEADLINES_EACH) return
      const by = idOf(request.signer), policy = this.#policiesOf(log, domain).at(-1), joined = this.#allows(log, by, domain === AUTHORITY_DOMAIN ? 'read' : 'write', logId)
      if (policy === undefined || !(joined || (domainLabel(domainRecordOf(log.authority.began, domain)) === 'public' && opensWrites(log.authority)))) return
      const signs = this.#dutyPolicy(log, domain) !== null || this.#dutyPolicy(log, AUTHORITY_DOMAIN) !== null, person = joined ? log.authority.accountOf(by) ?? by : ''
      const ahead = times.filter(t => t > now), come = Math.max(...times.filter(t => t <= now + policy.maxFutureSkewMs))
      let duty = signs ? await this.#dutyOf(log, domain, this.#voterKey(log)) : null
      const had = duty
      if (duty !== null && ahead.length > 0 && policy.closingEveryMs === null) {
        const told = keepDeadlines(await this.#get<ToldDeadlines>(EntryKeys.deadlines(logId, domain)) ?? { kept: [] }, ahead, person)
        duty = this.#deadlinesLeft(logId, domain, duty, told, duty.closed)
      }
      if (Number.isFinite(come)) {
        if (this.#askBudget(logId).take(domain, person === '' ? by : person, policy.intervalMs, now)) {
          // Closed already, or waited for: more of them change nothing
          if (duty !== null && come <= now && come > duty.closed && !duty.asked.includes(come) && duty.asked.length < MAX_ASKED) {
            // Where nothing here is dated at that time or later, it counts as the date of something that came now
            const open = duty.open.some(([t]) => t >= come && t <= now) ? duty.open : markDates(duty.open, [come], Math.max(policy.quietMs, policy.intervalMs), now, { fromMs: now, untilMs: now })
            duty = { ...duty, open, asked: [...duty.asked, come], rush: rushed(duty.rush, now, policy) }
          }
          this.#appended.add(logId)
          this.#announce(logId).asked.push([domain, come])
        }
      }
      if (duty === null || duty === had) return
      this.#put(EntryKeys.duty(logId, domain), duty satisfies VoteDuty)
      await this.#voteBy(logId, duty.asked === had!.asked ? duty.due! + policy.quietMs : now)
    })
  }

  /**
   * Where the log has this service count the days of what one key alone asks for (`signerChange`): its word once
   * they are over, for one change after each list. It counts by its own clock from when it saw a key behind the change,
   * since anybody can date an entry back. Returns when the next is due.
   */
  async #countDays(log: HostLogState, { key: by }: Voter): Promise<number | null> {
    const logId = log.genesis.logId, key = EntryKeys.counted(logId), { signers, signersAsks } = log.authority, now = this.#now()
    const had = (await this.#get<CountedDays>(key)) ?? { seen: {}, signed: null }
    if (!signers.by.includes(by.id) || (signersAsks.size === 0 && Object.keys(had.seen).length === 0)) return null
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

  /** Give the votes this service owes on one domain now, which close it past the dates of `over`; when it next owes something (null: nothing is). */
  async #voteOn(log: HostLogState, voter: Voter, domain: string, policy: ResolvedSettlement, duty: VoteDuty, over: readonly (VotedDomain & { readonly duty: VoteDuty; readonly deadlines: readonly OpenDate[] })[], given: ServiceVote[]): Promise<{ readonly duty: VoteDuty; readonly nextAt: number | null }> {
    const now = this.#now(), from = closesFrom(duty, policy), lastAt = async () => (await voter.journal.last(domain, 'entry'))?.n ?? null, unlisted = duty.cursor !== duty.seen || duty.deferred.some(c => c[1]! <= now)
    const openIn = (d: VoteDuty): OpenDate[] => [
      // Whoever had a right until then could still date something before that
      ...openEnds(authorityGenesisOf(log.genesis), log.authority, domain, d.closed).map(end => ({ ...end, unlisted: false })), ...over.flatMap(o => o.deadlines.filter(({ t }) => t > d.closed)), ...over.flatMap(({ domain: of, topics, duty: { open, asked, rush } }) => open.flatMap(([t, , untilMs]) =>
      // The times of a calendar everybody has known for long
      t > d.closed ? [{ t, knownMs: topics !== null ? t : Math.max(untilMs, t), unlisted: of === domain && d === duty && unlisted, asked: topics !== null || asked.some(a => a <= t), pauseMs: askedPause(policy, rush) }] : []))]
    if (openIn(duty).length === 0) return { duty, nextAt: null }
    const last = await lastAt(), due = voteDueAt(policy, openIn(duty), last, now)
    if (due === null || due > now) return { duty, nextAt: due }
    const reached: Listed[] = [], deferred: Listed[] = []
    for (const c of duty.deferred) (c[1] !== null && c[1] > now ? deferred : reached).push(c)
    const prefix = EntryKeys.entries(log.genesis.logId, domain), after = prefix + duty.cursor.slice(1)
    let { cursor } = duty, more = false
    if (duty.cursor !== duty.seen) for await (const row of this.store.iteratePrefix(prefix, { after })) {
      if (row.key <= after) continue
      if (reached.length >= VOTE_RUN_ENTRIES || cursor === duty.seen) { more = cursor !== duty.seen; break }
      const entry = decodeRecord<StoredLogEntry>(row.value), shown = shownAuthorTime(entry)
      ;(shown !== null && shown > now ? deferred : reached).push([entry.copy, shown])
      cursor = `s${row.key.slice(prefix.length)}`
    }
    const through = more || now < from ? -1 : Math.max(-1, closesThrough(policy, openIn(duty), now))
    const reachedBy = { ...duty, cursor, deferred }, nextAt = (d: VoteDuty, voted: number | null) => {
      const next = more ? now : voteDueAt(policy, openIn(d), voted, now)
      return next === null || more ? next : Math.max(next, from)
    }
    if (reached.length === 0 && through <= duty.closed) return { duty: reachedBy, nextAt: nextAt(reachedBy, last) }
    const said = await this.#say(log, voter, domain, policy, reachedBy, reached, through, given)
    return { duty: said, nextAt: nextAt(said, await lastAt()) }
  }

  /**
   * List these on `domain`, and close it through `through` where that is later than before: one vote, or as many as the list takes.
   * Each is in the journal before it is stored with the duty after it, so no two ever follow the same one. A vote says
   * nothing about what is dated later than itself, so an entry that hides its date is listed again until it can't be.
   */
  async #say(log: HostLogState, { key, journal }: Voter, domain: string, policy: ResolvedSettlement, duty: VoteDuty, reached: readonly Listed[], through: number, given: ServiceVote[]): Promise<VoteDuty> {
    const { genesis: { logId }, authority: { signers: { step: under } } } = log, now = this.#now(), skew = policy.maxFutureSkewMs
    const hidden = new Map([...duty.hidden, ...reached.flatMap(([copy, at]) => at === null ? [[copy, now + skew] as const] : [])])
    // What it has closed it can't list any more
    const list = new Map<string, number | null>([...[...hidden.keys()].map(copy => [copy, null] as const), ...reached.filter(([, at]) => at !== null && at > duty.closed)])
    const all = [...list], record = votesRecord(domainRecordOf(log.authority.began, domain)!), closes = through > duty.closed
    if (all.length === 0 && !closes) return duty
    let before: { readonly n: number; readonly id: string } | null = await journal.last(domain, 'entry')
    for (let from = 0; from === 0 || from < all.length; from += LISTED_AT_ONCE) {
      const at = Math.max(now, (before?.n ?? -1) + 1), last = from + LISTED_AT_ONCE >= all.length
      const parts: EntryPart[] = [['after', before === null ? null : hexToBytes(before.id)], ...voteParts({
        under, list: all.slice(from, from + LISTED_AT_ONCE).map(([copy, t]) => ({ copy: hexToBytes(copy), at: t })), closed: last && closes ? through : null,
      })]
      const head: EntryHead = { log: hexToBytes(logId), domain: record.domain, by: hexToBytes(key.id), at }, place = { domain, kind: 'entry', n: at } as const
      const { id, bytes: entry } = await journal.sign(place, async () => { const { id, entry } = await signVote(key, head, parts); return { id: bytesToHex(id), bytes: entry } })
      // Who hides nothing has one copy, named like the entry
      await this.#storeEntry(logId, { row: { domain: record.domain, label: domainLabel(record), id, copy: id, at, entry }, said: null, keys: [[KEY_SCHEME, key.publicKey]] }, skew)
      await journal.settled(place, id)
      given.push({ domain, id, atMs: at })
      before = { n: at, id }
    }
    return { ...duty, closed: closes ? through : duty.closed, hidden: [...hidden].filter(([, until]) => until > now) }
  }

  /**
   * Compare what is here of some domains, and of the votes on them (`votesDomain`), with another copy, all of them in one call. By
   * `(date, copy)` strictly (`(0, copy)` where the author is hidden), never by a position in a store. One round where both are equal.
   */
  compareCopies(logId: string, given: CopyMessages, options?: LogReader): Promise<CopiesCompared> {
    return this.#run(async () => {
      const log = await this.#getLog(logId), domains = Object.keys(given)
      if (domains.length > MAX_COMPARED) throw new Error('COMPARE_INVALID')
      // One that the other copy's rules began and those here don't know yet has nothing here
      for (const domain of domains) await this.#checkDomainRead(log, domainRecordOf(log.authority.began, domain) === undefined ? AUTHORITY_DOMAIN : domain, options?.reader)
      const seq = this.#seq ?? (await this.#get<number>(LogStoreKeys.seq)) ?? 0, out: Record<string, CopyCompared> = {}
      for (const domain of domains) out[domain] = await this.#negentropy(logId, domain).reconcile(given[domain]!)
      return { domains: out, next: `${log.store}.s${String(seq).padStart(15, '0')}`, lacks: await this.#lacking(log), ...(Object.keys(log.since).length > 0 ? { since: log.since } : {}) }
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

  /** A log's genesis, as part of its rights: anyone checks it against the log id with `isGenesisOf`. */
  genesisOf(logId: string, options?: LogReader): Promise<DomainLogGenesis> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      await this.#checkDomainRead(log, AUTHORITY_DOMAIN, options?.reader)
      return log.genesis
    })
  }

  /**
   * Take what another copy of the log holds, a page at a time: from a device that governs the log, or from another host that its
   * authority lists. That copy has these entries already, so nothing is decided on their arrival (`submitEntries`): each one and each
   * vote is only verified and stored, and a page given twice changes nothing.
   *
   * The entries of the authority come first and wait apart until the giver says that these were its last: only all of them together
   * say what holds, and whether it may give at all. A log that isn't here isn't found by anybody else before the giver has given all
   * of it. Then it opens, as one of which more can be elsewhere (`StoredLogMeta.restored`).
   */
  async giveCopy(logId: string, page: CopyPage, request: SignedHostRequest<CopyStep>): Promise<void> {
    const refused = await this.#run(async () => {
      const by = await this.#checkCopyRequest(logId, page, request), { end, since } = request.body
      this.#touched.add(logId)
      const there = async () => { const log = this.#logs.get(logId) ?? await this.#load(logId); return log === null || log.state === 'deleted' ? null : log }
      let held = await there()
      const genesis = held?.genesis ?? this.#givenGenesis(logId, page.genesis)
      // Before anything of the page is read: whoever may not give isn't told which domains there are
      if (held !== null && page.domain !== AUTHORITY_DOMAIN && !this.#mayGive(held, by)) throw new Error(MAY_NOT_GIVE)
      if (held !== null) this.#hearHost(held, by)
      const { entries, votes } = await this.#checkedPage(genesis, held?.authority.began ?? domainsOf(genesis), page), waits = page.domain === AUTHORITY_DOMAIN && entries.length > 0
      if (waits || held?.state !== 'open') this.#put(LogStoreKeys.givenAt(this.#now(), logId, by), 1)
      // (Its votes come in pages of their own, once its entries are here)
      if (page.domain === AUTHORITY_DOMAIN && votes.length === 0) {
        for (const { row, keys } of entries) if (await this.#storedCopy(logId, AUTHORITY_DOMAIN, row.copy) === null) this.#put(LogStoreKeys.given(logId, by) + row.copy, { row, keys } satisfies WaitingEntry)
        const no = end === 'page' ? null : await this.#takeAuthority(held, genesis, by)
        if (no !== null || end !== 'log') return no
        held = await there()
      } else if (waits) throw new Error('COPY_PAGE_INVALID')
      if (held === null) throw new Error('LOG_NOT_FOUND: the entries of its authority come first')
      const log = held
      if (!this.#mayGive(log, by)) throw new Error(MAY_NOT_GIVE)
      if (page.domain !== AUTHORITY_DOMAIN) {
        const { withdrawn, hidden } = log.authority
        const bare = entries.map((entry): NewEntry => {
          const { entry: body, ...stub } = entry.row, at = domainFactKey(page.domain, stub.id)
          if (withdrawn.has(at)) return { row: stub, said: null, keys: [] }
          if (body === undefined && stub.pruned !== true && !hidden.has(at)) throw new Error('COPY_ENTRY_INVALID')
          return entry
        })
        const fresh = await this.#storeCopies(log, bare)
        for (const entry of fresh) await this.#noteGuest(log, entry)
        await this.#noteGiven(logId, fresh)
        // What is given twice counts once: of two givers the one whose copy goes further back says how far
        if (since !== undefined && since < (log.since[page.domain] ?? (log.state === 'open' ? -1 : Number.POSITIVE_INFINITY))) {
          const { [page.domain]: _, ...rest } = log.since
          log.since = log.state === 'open' && since < 0 ? rest : { ...rest, [page.domain]: since }
          this.#saveMeta(log)
        }
      }
      const added = await this.#storeCopies(log, votes), key = this.#voterKey(log)
      if (log.state === 'open') {
        await this.#cameNow(log)
        if (added.some(({ entry }) => bytesToHex(outerEntry(entry!).entry.head.by) === key.id)) await this.#forgot(log, await this.#voterOf(log))
      } else if (end === 'log') {
        log.state = 'open'
        log.since = Object.fromEntries(Object.entries(log.since).filter(([, since]) => since >= 0))
        this.#saveMeta(log)
        this.#appended.add(logId)
        const opened = this.#announce(logId)
        opened.entries = null
        opened.sealed = null
        opened.domains = null
        // While it was filled it wasn't found, for those it goes by either
        this.#follow(logId, null, log.authority)
        this.#oweNews(logId)
        await this.#cameNow(log)
      }
      return null
    })
    if (refused !== null) throw new Error(refused)
  }

  async #checkCopyRequest(logId: string, page: CopyPage, request: SignedHostRequest<CopyStep> | undefined): Promise<PrincipalId> {
    if (request === undefined) throw new Error('COPY_UNAUTHORIZED: a signed give_copy request is required')
    const problem = request.body?.domain !== page?.domain || !['page', 'domain', 'log'].includes(request.body.end)
      || (request.body.since !== undefined && (request.body.end !== 'domain' || page.domain === AUTHORITY_DOMAIN || !Number.isSafeInteger(request.body.since) || request.body.since < -1)) ? 'REQUEST_MISMATCH' : this.#requestProblem(request, 'give_copy', logId)
    if (problem !== null) throw new Error(`COPY_UNAUTHORIZED: ${problem}`)
    const by = idOf(request.signer), nonceKey = `copy:${logId}:${by}:${request.nonce}`
    const refused = await this.#checkFresh(request.issuedAtMs, nonceKey)
    if (refused !== null) throw new Error(`COPY_UNAUTHORIZED: ${refused}`)
    this.#useNonce(nonceKey, request.issuedAtMs)
    return by
  }

  /** The genesis that came with a page of a log that isn't here. */
  #givenGenesis(logId: string, given: DomainLogGenesis | undefined): DomainLogGenesis {
    if (given === undefined) throw new Error('LOG_NOT_FOUND: its genesis comes with it')
    const genesis = asRead(given)
    if (genesis.logId !== logId) throw new Error('COPY_PAGE_INVALID')
    assertGenesisRecords(genesis)
    assertForkBaseBeforeGenesis(genesis)
    return genesis
  }

  /** Whether `by` may give this log what its own copy has: a device by `mayRestore`, or a host that the authority lists. */
  #mayGive({ genesis, authority }: Pick<HostLogState, 'genesis' | 'authority'>, by: PrincipalId): boolean {
    return isLogHost(authority.hosts, by) || (!this.#isSuspended({ genesis, authority }, by) && mayRestore(authorityGenesisOf(genesis), authority, by, this.#now()))
  }

  /** All that `by` had of the authority is here: it joins what the log has, or begins the log, if together they let it. Otherwise what it gave goes, and this answers why. */
  async #takeAuthority(log: HostLogState | null, genesis: DomainLogGenesis, by: PrincipalId): Promise<string | null> {
    const { logId } = genesis, rows = await this.#scan(LogStoreKeys.given(logId, by))
    if (log !== null && rows.length === 0) return this.#mayGive(log, by) ? null : MAY_NOT_GIVE
    const given = rows.map(({ value }): NewEntry => { const { row, keys } = decodeRecord<WaitingEntry>(value); return { row, keys, said: row.entry === undefined ? null : readEntry(decodeEntry(row.entry)) } })
    const { registers } = await this.#authorityAt({ genesis }, given.filter(({ said }) => said !== null))
    for (const { key } of rows) this.#del(key)
    if (!this.#mayGive({ genesis, authority: registers }, by)) return MAY_NOT_GIVE
    if (log !== null) { await this.#addAuthority(log, given); await this.#noteGiven(logId, given.map(({ row }) => row)); return null }
    // Whoever deleted it here decided that. Only a person's device takes that back, no other host
    if ((await this.#meta(logId))?.state === 'deleted' && isLogHost(registers.hosts, by)) return 'LOG_DELETED: this host deleted the log'
    this.#put(LogStoreKeys.meta(logId), { protocol: CHRONOLOG_PROTOCOL, genesis: genesisBytes(genesis), store: newStoreName(), state: 'filling', restored: true } satisfies StoredLogMeta)
    await this.#storeCopies({ genesis, authority: registers }, given)
    await this.#nameContent(logId, contentNamer.genesis, contentResourceHashes([genesis]))
    this.#putAuthority(logId, null, registers)
    this.#logs.delete(logId)
    await this.#load(logId)
    await this.#noteLacks(logId, [parseCasRef(genesis.interpreter)])
    await this.#noteGiven(logId, given.map(({ row }) => row))
    return null
  }

  /** Drop what somebody began to give and didn't give to the end: what waits of the authority, and a log that never opened. */
  async #dropGiven(logId: string, by: string): Promise<void> {
    const log = this.#logs.get(logId) ?? await this.#load(logId)
    // One that lists this host is being filled by it, however long the other hosts are away (`HostCopies`)
    if (log?.state === 'filling' && !isLogHost(log.authority.hosts, this.identity.id)) { await this.#deleteLog(log); this.#del(LogStoreKeys.meta(logId)); this.#logs.delete(logId) }
    else for (const key of await this.#keys(LogStoreKeys.given(logId, by))) this.#del(key)
  }

  /** The page's entries, and the votes on them as entries of their own domain, with the keys of who signed them: every one verified. */
  async #checkedPage(genesis: DomainLogGenesis, domains: Pick<LogDomains, 'get'>, page: CopyPage): Promise<{ readonly entries: readonly NewEntry[]; readonly votes: readonly NewEntry[] }> {
    const spec = domains.get(page.domain)
    const entries = page.entries ?? [], votes = page.votes ?? []
    if (!spec || !Array.isArray(entries) || !Array.isArray(votes) || entries.length + votes.length > COPY_PAGE_ENTRIES) throw new Error('COPY_PAGE_INVALID')
    const records = votesRecord(spec), keyOf = keysBeside(page.keys)
    const whole = ({ row, entry: said }: CheckedEntry): NewEntry => ({ row, said, keys: signerKeys([row.entry!], keyOf) })
    const given = (votes as readonly Uint8Array[]).map(vote => { try { return entryRow(genesis.logId, records, vote) } catch (err) { throwHostFault(err); throw new Error('COPY_ENTRY_INVALID', { cause: err }) } })
    // What stands for the last of a page came with the page before
    const named = new Set<string>()
    for (const { outer } of given) if (outer.entry.seal === null && await this.#followed(genesis.logId, outer)) for (const name of votesNames(outer)) named.add(name)
    const standing = votesStanding(given.map(({ outer }) => outer), keyOf, name => named.has(name))
    return {
      votes: given.map(({ row, outer }) => {
        if (!standing.has(outer)) throw new Error('COPY_ENTRY_INVALID')
        return whole({ row, outer, entry: 'sealing' in outer.entry ? null : readEntry(outer.entry, outer) })
      }),
      entries: (entries as readonly StoredLogEntry[]).map(entry => {
        // Of one whose content the log took back there is the place alone
        const checked = entry?.entry instanceof Uint8Array ? checkedEntry(genesis, spec, entry.entry, keyOf) : null
        if (entry?.domain !== page.domain || (entry.entry === undefined ? !isStub(spec, entry) : checked === null)) throw new Error('COPY_ENTRY_INVALID')
        if (checked !== null) return whole(checked)
        const { domain, label, id, copy, at } = entry
        return { row: { domain, label, id, copy, at, ...(entry.pruned === true ? { pruned: true as const } : {}) }, said: null, keys: [] }
      }),
    }
  }

  /** Store the checked ones that aren't here yet, each at a fresh position; answers with those. */
  async #storeCopies(log: Pick<HostLogState, 'genesis' | 'authority'>, entries: readonly NewEntry[]): Promise<StoredLogEntry[]> {
    const { logId } = log.genesis, fresh: StoredLogEntry[] = []
    for (const entry of entries) {
      const { domain, copy } = entry.row
      if (await this.#storedCopy(logId, domain, copy) === null) fresh.push(await this.#storeEntry(logId, entry, this.#maxFutureSkewMs(log, votedOn(domain) ?? domain)))
    }
    return fresh
  }

  #authorityIs(log: HostLogState, registers: AuthorityRegisters): void {
    log.authority = registers
    log.fold = null
  }

  /** Authority entries that another copy has, whatever their dates, or a batch of them (`#putCertificate`): it is folded again, and what they withdraw or hide goes. */
  async #addAuthority(log: HostLogState, entries: readonly NewEntry[], batch?: SequenceCertificate): Promise<void> {
    const rules = await this.#rulesOf(log), fresh = new Set((await this.#storeCopies(log, entries)).map(row => row.id))
    if (fresh.size === 0 && batch === undefined) return
    if (batch !== undefined) await rules!.add([], [batch])
    const before = log.authority, { registers } = await this.#authorityAt(log, rules === undefined ? [] : entries.filter(({ row, said }) => said !== null && fresh.has(row.id)))
    this.#authorityIs(log, registers)
    this.#saveAuthority(log)
    await this.#forgetWithdrawn(log, before)
    await this.#cameNow(log)
  }

  /** What the authority withdrew or hid since `before` goes from every domain. */
  async #forgetWithdrawn(log: HostLogState, before: AuthorityRegisters): Promise<void> {
    if (log.authority.withdrawn.size <= before.withdrawn.size && log.authority.hidden.size <= before.hidden.size) return
    for (const { domain } of log.authority.began.records) {
      await this.#forgetEntries(log, domain, [...factsNamedIn(log.authority.withdrawn, domain)].filter(id => !before.withdrawn.has(domainFactKey(domain, id))), { withdrawn: true })
      await this.#forgetHidden(log, domain, before)
    }
  }

  /** Note the sign-in that a guest's entry from another copy carries (signals). */
  async #noteGuest(log: HostLogState, row: StoredLogEntry): Promise<void> {
    const { genesis } = log, { logId } = genesis, spec = domainRecordOf(log.authority.began, row.domain)
    if (row.entry === undefined || spec === undefined || domainLabel(spec) !== 'public') return
    const entry = readEntry(decodeEntry(row.entry)), registers = await this.#registersBefore(log, row.at), topic = entry.commands[0]?.topic
    if (topic === undefined || isJoined(registers, entry.by)) return
    const guest = guestStanding(authorityGenesisOf(genesis), registers, entry, topic, row.at)
    const signedIn = guest !== undefined && guest.joins === undefined && guest.account !== null ? signedInGuestOf(entry) : null
    if (signedIn === null) return
    const key = EntryKeys.signedInGuest(logId, entry.by)
    this.#put(key, laterSignedInGuest(await this.#get<SignedInGuest>(key), signedIn))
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

  /** Mark nodes whose whole graph the log holds: from here on each counts as naming what it links, and what a program only names (`contentNamedIn`): that stays as long, but may come later. */
  async #markWhole(logId: string, nodes: ReadonlyMap<string, NodeRead>): Promise<void> {
    const hashes = [...nodes.keys()]
    const marks = await this.#getMany<ContentMark>(hashes.map(hash => LogStoreKeys.content(logId, hash)))
    const links = new Map<string, number>(), fresh: string[] = [], named: string[] = []
    for (const [i, hash] of hashes.entries()) {
      const [state, uses, kept] = marks[i] ?? NO_CONTENT
      if (state >= ContentState.WHOLE) continue
      this.#put(LogStoreKeys.content(logId, hash), [ContentState.WHOLE, uses, kept] satisfies ContentMark)
      const node = nodes.get(hash)!, names = contentNamedIn(node.bytes)
      for (const link of [...node.links, ...names]) links.set(link, (links.get(link) ?? 0) + 1)
      fresh.push(hash); named.push(...names)
    }
    const linked = [...links]
    for (const [i, mark] of (await this.#getMany<ContentMark>(linked.map(([hash]) => LogStoreKeys.content(logId, hash)))).entries()) {
      const [state, uses, kept] = mark ?? NO_CONTENT
      this.#put(LogStoreKeys.content(logId, linked[i]![0]), [state, uses + linked[i]![1], kept] satisfies ContentMark)
    }
    this.#lacksNoMore(logId, fresh)
    await this.#noteLacks(logId, named)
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
          if (encoded !== null) { const node = decodeCasNode(encoded); next.push(...node.links, ...contentNamedIn(node.bytes)) }
          this.#del(LogStoreKeys.content(logId, hash))
          dropped.push(hash)
          if (!elsewhere) { this.#del(`cas/pub/${hash}`); deleted++ }
        }
      }
      level = next
    }
    if (deleted > 0) this.#contentGone()
    await this.#foundContent(logId, dropped)
    this.#lacksNoMore(logId, dropped)
    return deleted
  }

  /** The log names this content: what isn't here with all it links is noted until it comes (`#lacksNoMore`). */
  async #noteLacks(logId: string, hashes: readonly string[]): Promise<void> {
    const log = this.#logs.get(logId)
    if (log === undefined || hashes.length === 0) return
    const marks = await this.#getMany<ContentMark>(hashes.map(hash => LogStoreKeys.content(logId, hash))), left = hashes.filter((_, i) => { const state = marks[i]?.[0]; return state !== ContentState.LEAF && state !== ContentState.WHOLE })
    const shared = await this.#sharedManyWhole(left)
    for (const [i, hash] of left.entries()) {
      if (shared[i]) continue
      this.#put(LogStoreKeys.lackedContent(logId, hash), 1)
      if (!log.lacks) { log.lacks = true; this.#saveMeta(log) }
    }
  }

  #lacksNoMore(logId: string, hashes: readonly string[]): void {
    if (this.#logs.get(logId)?.lacks === true) for (const hash of hashes) this.#del(LogStoreKeys.lackedContent(logId, hash))
  }

  /** What another copy gave names this content, which it may not have had itself. */
  async #noteGiven(logId: string, entries: readonly StoredLogEntry[]): Promise<void> {
    for (let roots = [...new Set(entries.flatMap(row => (row.entry === undefined ? [] : contentOf(row))))]; roots.length > 0;) {
      const absent = await this.#absentContent(logId, roots)
      if (absent === null) return
      const under = new Set(absent.map(({ root }) => root))
      await this.#noteLacks(logId, [...under])
      roots = roots.filter(root => !under.has(root))
    }
  }

  /** Content that the log names and that isn't here: what never came, and nodes that were lost. */
  async #lacking(log: HostLogState): Promise<readonly string[]> {
    const { logId } = log.genesis, prefix = LogStoreKeys.lackedContent(logId), lacks = [...await this.#lost(logId)]
    if (log.lacks) {
      const rows = (await this.#keys(prefix)).map(key => key.slice(prefix.length)), came = await this.#sharedManyWhole(rows), never = rows.filter((_, i) => !came[i])
      // Shared content has got it since
      this.#lacksNoMore(logId, rows.filter((_, i) => came[i]))
      if (never.length === 0) { log.lacks = false; this.#saveMeta(log) }
      lacks.push(...never)
    }
    return lacks.slice(0, MAX_LACKS_NAMED)
  }

  /**
   * A read found these nodes missing, though the log holds them, or shared content vouched for them (`vouched`).
   * Until they are back no `WHOLE` counts as held
   * (`heldWhole`), so a device that has them finds its way down to them and sends them again. The marks stay: they
   * say who names what.
   */
  async #loseContent(logId: string, hashes: readonly string[], vouched = false): Promise<void> {
    const marks = await this.#getMany<ContentMark>(hashes.map(hash => LogStoreKeys.content(logId, hash)))
    const before = await this.#lost(logId), lost = new Set(before)
    for (const [i, hash] of hashes.entries()) {
      if ((vouched || (marks[i]?.[0] ?? ContentState.NONE) !== ContentState.NONE) && lost.size < MAX_LOST_CONTENT && (await this.#cas.getRaw(hash, 'public')) === null) lost.add(hash)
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
   * Delete what was broken off more than a day ago: nodes that no root took in, and entries of an authority that its giver didn't
   * give to the end (`giveCopy`). A host runs it now and then. What an entry named goes when the last entry naming it is withdrawn, without a sweep.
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
      const begun = (await this.#scan('given/')).map(({ key }) => ({ key, at: Number(key.split('/')[1]), who: key.split('/').slice(2).join('/') }))
      const going = new Set(begun.filter(({ at }) => at > this.#now() - LOOSE_CONTENT_MS).map(({ who }) => who))
      for (const { key, at, who } of begun) {
        if (at > this.#now() - LOOSE_CONTENT_MS) break
        if (!going.has(who)) await this.#dropGiven(...who.split('/') as [string, string])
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
      const { deleted, shared } = await this.#deleteLog(log)
      return { deletedLogId: logId, deletedNodes: deleted, sharedNodes: shared }
    })
  }

  /**
   * What another copy of the log would take (signed `copy_size` request by whoever governs): `bytes` of its own, and apart from it the images
   * that its programs name and that it doesn't keep itself, each with its size where that is known. It reads all of the log's content once.
   */
  async copySize(request: SignedHostRequest<Record<string, never>>): Promise<CopySize> {
    const { logId } = request, hashes = await this.#run(async () => {
      const checked = await this.#checkRequest(await this.#getLog(logId), request, 'copy_size', 'govern')
      if (!checked.ok) throw new Error(checked.reason)
      return (await this.#keys('content/')).flatMap(key => { const [, hash, holder] = key.split('/') as [string, string, string]; return holder === logId ? [hash] : [] })
    })
    const kept = new Set<string>(), named = new Set<string>()
    let bytes = 0
    for await (const { value } of this.store.iteratePrefix(LogStoreKeys.log(logId))) bytes += value.length
    for (let i = 0; i < hashes.length; i += CONTENT_DROP_PARALLEL) for (const [j, raw] of (await Promise.all(hashes.slice(i, i + CONTENT_DROP_PARALLEL).map(hash => this.#cas.getRaw(hash, 'public')))).entries()) {
      if (raw === null) continue
      kept.add(hashes[i + j]!)
      bytes += raw.length
      for (const hash of contentNamedIn(decodeCasNode(raw).bytes)) named.add(hash)
    }
    const apart = [...named].filter(hash => !kept.has(hash)).sort(), sizes: (number | null)[] = []
    for (let i = 0; i < apart.length; i += LOG_SERVICE_HOLDS_CONTENT_HASHES) sizes.push(...await this.#sizes(this.#shared, apart.slice(i, i + LOG_SERVICE_HOLDS_CONTENT_HASHES)))
    return { bytes, named: apart.map((hash, i) => ({ hash, bytes: sizes[i]! })) }
  }

  async #sizes(from: ContentHost | null, hashes: readonly string[]): Promise<readonly (number | null)[]> {
    return hashes.length === 0 ? [] : await from?.size?.(hashes) ?? hashes.map(() => null)
  }

  /** How many bytes the content that is given to anybody takes under each of `hashes`, or null where that isn't known. */
  async contentSize(hashes: readonly string[]): Promise<readonly (number | null)[]> {
    if (!Array.isArray(hashes) || hashes.length > LOG_SERVICE_HOLDS_CONTENT_HASHES || !hashes.every(hash => typeof hash === 'string' && /^[0-9a-f]{64}$/u.test(hash))) throw new Error('CONTENT_INVALID')
    return this.#sizes(this.#sharedWithAll, hashes)
  }

  async #deleteLog(log: HostLogState): Promise<{ readonly deleted: number; readonly shared: number }> {
    const { logId } = log.genesis
    for (const key of await this.#keys(LogStoreKeys.log(logId))) this.#del(key)
    this.#del(EntryKeys.nextVote(logId))
    this.#noteHosts(logId, null)
    // Nothing happens there any more
    for (const watcher of this.#watchers) if (watcher.logId === logId) watcher.end()
    log.state = 'deleted'
    this.#saveMeta(log)
    return this.#deleteContent(logId)
  }

  /**
   * Store public content for a log (program modules, packages, public assets): CAS nodes whose
   * hashes are checked, retained for the log, and served by `getContent`. Needs `write`. Private
   * content never comes here in plaintext; it travels sealed.
   */
  putContent(request: PutContentRequest): Promise<{ readonly stored: number }> {
    return this.#run(async () => {
      const { stored, refused } = await this.#ingestContent(request)
      return { stored, refused: refused ?? await this.#nameResults(request) }
    }).then(({ stored, refused }) => {
      if (refused !== null) throw new Error(refused)
      return { stored }
    })
  }

  /**
   * Roots that go with the claims of stored entries (`PutContentBody.results`): each is kept as long as the contents of its entry are. The answer is why not,
   * where one lacks a node. Of an entry that isn't here, or whose contents are gone, nothing is kept.
   */
  async #nameResults({ logId, body: { results = [] } }: PutContentRequest): Promise<string | null> {
    if (!Array.isArray(results) || results.length > SUBMIT_BATCH_ENTRIES) throw new Error('CONTENT_INVALID')
    for (const result of results as readonly unknown[]) {
      const [domain, copy, roots] = Array.isArray(result) ? result as unknown[] : []
      if (typeof domain !== 'string' || typeof copy !== 'string' || !Array.isArray(roots) || roots.length > MAX_ENTRY_CONTENT || ![copy, ...roots as unknown[]].every(hash => typeof hash === 'string' && /^[0-9a-f]{64}$/u.test(hash))) throw new Error('CONTENT_INVALID')
      if ((await this.#storedCopy(logId, domain, copy))?.entry === undefined) continue
      const absent = await this.#absentContent(logId, roots as string[])
      if (absent !== null) return `CONTENT_UNAVAILABLE:${absent.map(({ hash }) => hash).join(',')}: ${await this.#tellAbsent(absent)}`
      const namer = contentNamer.results(copy), all = [...new Set([...await this.#get<readonly string[]>(LogStoreKeys.contentNames(logId, namer)) ?? [], ...roots as string[]])]
      if (all.length <= MAX_ENTRY_CONTENT) await this.#nameContent(logId, namer, all)
    }
    return null
  }

  /**
   * Validate, authorize, meter, store and retain a `put_content` request inside the active service transaction. `refused`: a root
   * lacks a node. Then no root is kept, but the nodes that came stay, loose like any without a root, so nobody sends them twice.
   */
  async #ingestContent(request: PutContentRequest): Promise<{ readonly stored: number; readonly plainNodes: ReadonlyMap<string, Uint8Array>; readonly refused: string | null }> {
    const log = await this.#getLog(request.logId, idOf(request.signer))
    const checked = await this.#checkRequest(log, request, 'put_content', null)
    if (!checked.ok) throw new Error(`CONTENT_UNAUTHORIZED:${checked.reason}`)
    const body: unknown = request.body
    const rawCredential: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['credential'] : undefined
    let guest: { readonly account: string | null } | undefined
    if (!isLogHost(log.authority.hosts, checked.signerHex) && (!isJoined(log.authority, checked.signerHex) || !this.#writesIn(log, log.authority, checked.signerHex, this.#now()))) {
      guest = guestContentStanding(authorityGenesisOf(log.genesis), log.authority, checked.signerHex, rawCredential, this.#now())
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
    const rootHashes: string[] = []
    for (const r of roots) {
      if (typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r)) throw new Error('CONTENT_INVALID')
      rootHashes.push(r)
    }
    // A guest's upload counts like a guest's entry: without it, anyone a log lets write as a guest could store and retain content without bound
    if (guest !== undefined && (nodes.length > 0 || rootHashes.length > 0)) {
      const domains = log.authority.began.records.filter(d => domainLabel(d) === 'public').map(d => d.domain)
      const refused = this.#countGuest(log, domains, { key: checked.signerHex, account: guest.account, bytes: 0 })
      if (refused !== null && !refused.ok) throw new Error(`CONTENT_RATE_LIMITED:${refused.code}`)
    }
    // What of them is no node the store refuses next
    const sent = new Map(nodes.map(n => [n.hash, casNodeView(n.encoded)] as const))
    if (nodes.length > 0) await this.#cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: 'public' as const })))
    await this.#foundContent(request.logId, nodes.map(n => n.hash))
    this.#lacksNoMore(request.logId, nodes.flatMap(n => (sent.get(n.hash)!.links.length === 0 ? [n.hash] : [])))
    // A leaf is whole at once; an internal node once its graph is checked, under a root.
    const marks = await this.#getMany<ContentMark>(nodes.map(n => LogStoreKeys.content(request.logId, n.hash)))
    for (const [i, { hash }] of nodes.entries()) {
      const [state, uses, kept] = marks[i] ?? NO_CONTENT
      if (state === ContentState.NONE) this.#put(LogStoreKeys.content(request.logId, hash), [sent.get(hash)!.links.length === 0 ? ContentState.LEAF : ContentState.NODE, uses, kept] satisfies ContentMark)
    }
    // Each root must have its full graph here, sent now or held before: it is then marked whole,
    // so `holdsContent` and future CoW deltas recognize it in O(1). Roots missing a
    // node are refused (`CONTENT_UNAVAILABLE:<hash>,…`): kept, they would be named held while a reader
    // finds the node missing.
    const absent = await this.#absentContent(request.logId, rootHashes, sent)
    if (absent === null) await this.#keepRoots(request.logId, rootHashes)
    // The rest is loose until a root takes it in
    const loose = (await this.#getMany<ContentMark>(nodes.map(n => LogStoreKeys.content(request.logId, n.hash)))).flatMap((m, i) => (m !== null && m[1] === 0 && m[2] === 0 ? [nodes[i]!.hash] : []))
    if (loose.length > 0) this.#put(LogStoreKeys.looseContent(this.#now(), request.logId, loose[0]!), loose)
    return { stored: nodes.length, plainNodes, refused: absent === null ? null : `CONTENT_UNAVAILABLE:${absent.map(({ hash }) => hash).join(',')}: ${await this.#tellAbsent(absent)}` }
  }

  /**
   * The nodes under `roots` that the log lacks and shared content doesn't vouch for (at most `MAX_ABSENT_NAMED`, the upper
   * ones first), or null when all of it is held. The one rule for every request that names roots: `putContent`, and each entry
   * that declares some. Whoever is told of a node here sends it (`NamedContent`), and fetches it first where it only knows the
   * link: `getContent` also serves shared nodes that nobody vouches for yet, as of an image that is still being put there.
   *
   * Leaf nodes (0 links) are marked on upload, and verified roots and their internal subtrees are marked `WHOLE` in
   * `LogStoreKeys.content`, so incremental CoW updates (e.g. a few dirty 4 KiB pages of a Merkle RAM tree) never re-read
   * unchanged leaves or already-complete subtrees. Shared content (`content`) is asked in batch before the log's own
   * marks, so OS images, kits, and public parent lineage nodes skip per-key miss I/O.
   */
  async #absentContent(logId: string, roots: readonly string[], sent?: ReadonlyMap<string, NodeRead>): Promise<readonly [AbsentNode, ...AbsentNode[]] | null> {
    const todo = [...new Set(roots)], linkedBy = new Map<string, string | null>(todo.map(root => [root, null])), absent: AbsentNode[] = []
    if (todo.length === 0) return null
    const lost = await this.#lost(logId), wrong = await this.#vouchedWrongly(lost)
    const whole = new Map<string, NodeRead>(), back: string[] = []
    for (let at = 0; at < todo.length && absent.length < MAX_ABSENT_NAMED;) {
      const frontier = todo.slice(at, at + CONTENT_WALK_PARALLEL)
      at += frontier.length
      const read = new Map<string, NodeRead>()
      const asked = frontier.filter(hash => { const node = sent?.get(hash); if (node !== undefined) read.set(hash, node); return node === undefined })
      const flags = await this.#sharedManyWhole(asked), vouched = new Set(asked.filter((_, i) => flags[i]))
      const rest = wrong ? asked : asked.filter(hash => !vouched.has(hash))
      const marks = await this.#getMany<ContentMark>(rest.map(hash => LogStoreKeys.content(logId, hash)))
      const open = rest.map((hash, i) => ({ hash, state: marks[i]?.[0] ?? ContentState.NONE })).filter(({ hash, state }) => !heldWhole(state, hash, lost))
      for (const [hash, node] of await readNodes(this.#readOwn, open.filter(({ hash, state }) => state !== ContentState.NONE && !lost.has(hash)).map(({ hash }) => hash))) read.set(hash, node)
      const elsewhere = open.filter(({ hash }) => !read.has(hash))
      // Vouched for one by one, but not as a graph any more (`wrong`): these are gone through where they are
      for (const [hash, node] of await readNodes(this.#shared?.read, elsewhere.filter(({ hash }) => vouched.has(hash)).map(({ hash }) => hash))) {
        read.set(hash, node)
        if (lost.has(hash)) back.push(hash)
      }
      for (const { hash, state } of elsewhere) {
        if (read.has(hash) || absent.length >= MAX_ABSENT_NAMED) continue
        let root = hash
        for (let above = linkedBy.get(root); above != null; above = linkedBy.get(root)) root = above
        absent.push({ hash, root, linkedBy: linkedBy.get(hash) ?? null, inLog: state === ContentState.NONE ? 'never stored' : 'stored once, its bytes are gone', vouched: vouched.has(hash) })
      }
      for (const hash of frontier) {
        const node = read.get(hash)
        if (node === undefined || node.links.length === 0) continue
        whole.set(hash, node)
        for (const link of node.links) if (!linkedBy.has(link)) { linkedBy.set(link, hash); todo.push(link) }
      }
    }
    if (absent.length > 0) return absent as [AbsentNode, ...AbsentNode[]]
    await this.#foundContent(logId, back)
    await this.#markWhole(logId, whole)
    return null
  }

  /** What is missing and where this host looked, in words for whoever has to find out why. */
  async #tellAbsent([{ hash, root, linkedBy, inLog, vouched }, ...more]: readonly [AbsentNode, ...AbsentNode[]]): Promise<string> {
    const shared = this.#shared === null ? 'there is none' : vouched ? 'vouched for and not there'
      : (await readNodes(this.#shared.read, [hash])).size > 0 ? 'there, but not vouched for with all it links' : 'not there'
    return `${hash}${linkedBy === null ? '' : `, linked by ${linkedBy === root ? '' : `${linkedBy} under `}${root}`}, is missing (in the log: ${inLog}; in shared content: ${shared})${more.length > 0 ? `, and ${more.length} more` : ''}`
  }

  async #contentUnavailable(id: string, absent: readonly [AbsentNode, ...AbsentNode[]]): Promise<ContentUnavailable> {
    return { ok: false, code: 'CONTENT_UNAVAILABLE', missing: absent.map(({ hash }) => hash), reason: `entry ${id} declares content ${absent[0].root}: ${await this.#tellAbsent(absent)}` }
  }

  /**
   * Shared content vouched for a node it couldn't give (`#loseContent`): what it says of whole graphs doesn't hold here.
   * Until that node is back it counts for nothing, and the graphs are gone through.
   */
  async #vouchedWrongly(lost: ReadonlySet<string>): Promise<boolean> {
    return lost.size > 0 && (await this.#sharedManyWhole([...lost])).includes(true)
  }

  readonly #readOwn: ContentHost['read'] = (...asked) => this.#cas.getTransferBodies(...asked)

  /** Of which of them shared content has all (`ContentHost.whole`). */
  async #sharedManyWhole(hashes: readonly string[], shared = this.#shared): Promise<readonly boolean[]> {
    return shared === null || hashes.length === 0 ? hashes.map(() => false) : shared.whole(hashes)
  }

  /**
   * Of `hashes`, the ones whose whole graph the log holds as content: a root or internal subtree
   * whose graph the log was found to hold (`contentComplete`), or one shared content holds whole.
   * A writer asks before it publishes (`LogSession.publishContent`) and sends nothing under a held
   * node. Read-only: runs concurrently outside `#queue` with parallel lookups.
   * Checks shared content (`content`) first so OS images, kits, and public parent lineage nodes resolve in
   * batch before querying per-log CAS storage for remaining hashes.
   */
  holdsContent(logId: string | null, hashes: readonly string[]): Promise<{ readonly held: readonly string[] }> {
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
      if (logId === null) { const flags = await this.#sharedManyWhole(unique, this.#sharedWithAll); return { held: unique.filter((_, i) => flags[i]) } }
      await this.#awaitCommitted()
      // Also of a log that another host is still filling
      if (!['open', 'filling'].includes(this.#logs.get(logId)?.state ?? '')) await this.#run(() => this.#getLog(logId))
      if (unique.length === 0) return { held: [] }
      const lost = lostIn((await readBytesMany(this.store, [LogStoreKeys.lostContent(logId)]))[0] ?? null)
      const flags = await this.#vouchedWrongly(lost) ? [] : await this.#sharedManyWhole(unique), held = new Set(unique.filter((_, i) => flags[i]))
      const rest = unique.filter(hash => !held.has(hash))
      const marks = rest.length === 0 ? [] : await readBytesMany(this.store, rest.map(hash => LogStoreKeys.content(logId, hash)))
      for (const [i, hash] of rest.entries()) {
        const raw = marks[i] ?? null
        if (raw !== null && heldWhole(decodeRecord<ContentMark>(raw)[0], hash, lost)) held.add(hash)
      }
      return { held: unique.filter(hash => held.has(hash)) }
    })()
  }

  /**
   * Public content of a log by hash: the nodes held, and the hashes it does not hold. With
   * `encodings: ['deflate-raw']` a node stored compressed comes back as its compressed body
   * (`encodeCasBody`), which the caller inflates and hash-checks; the answer's byte budget counts
   * plain bytes either way. With `closure: true` the answer goes on, while its byte budget lasts,
   * with what the answered nodes link, breadth first (a node after the one linking it), so a
   * reader fetching a whole tree gets it in about one answer per budget; a linked node the log
   * does not hold is left out, never reported absent. With `links: true` each node says what it links,
   * for a caller that passes its body on without opening it.
   */
  getContent(
    logId: string | null,
    hashes: readonly string[],
    options?: { readonly encodings?: readonly string[]; readonly closure?: boolean; readonly links?: boolean; readonly maxBytes?: number; readonly signal?: AbortSignal },
  ): Promise<{ readonly nodes: readonly TransferredCasNode[]; readonly absent: readonly string[] }> {
    return this.#contentOf(logId, hashes, options)
  }

  #contentOf(
    logId: string | null,
    hashes: readonly string[],
    options?: { readonly encodings?: readonly string[]; readonly closure?: boolean; readonly links?: boolean; readonly maxBytes?: number; readonly signal?: AbortSignal },
  ): Promise<{ readonly nodes: readonly TransferredCasNode[]; readonly absent: readonly string[] }> {
    options?.signal?.throwIfAborted()
    return (async () => {
      await this.#awaitCommitted()
      options?.signal?.throwIfAborted()
      if (logId !== null && this.#logs.get(logId)?.state !== 'open') await this.#run(() => this.#getLog(logId))
      if (!Array.isArray(hashes) || hashes.length > 4096) throw new Error('CONTENT_INVALID')
      const compression = acceptsDeflate(options) ? 'deflate-raw' : 'none', shared = logId === null ? this.#sharedWithAll : this.#shared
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
      const wantsLinks = options?.closure === true || options?.links === true
      const transferOptions = wantsLinks ? { links: true } : {}
      // The external image store has no revision signal. Share pending reads there,
      // but never use a log's private grant as evidence that the image contains a hash.
      const readTransfer = async (from: ContentHost['read'], batch: readonly string[]): Promise<readonly TransferOutcome[]> => {
        if (batch.length === 0) return []
        const local = from === this.#readOwn, cas = this.#cas
        if (local && (cas.readCacheIdentity !== this.#transferIdentity || cas.sweepEpoch !== this.#transferEpoch)) {
          this.#invalidateTransfers()
          this.#transferIdentity = cas.readCacheIdentity
          this.#transferEpoch = cas.sweepEpoch
        }
        const generation = this.#transferGeneration
        const prefix = `${local ? generation : logId === null ? 'all' : 'shared'}:${compression}:${wantsLinks ? 1 : 0}:`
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
          const fresh = from(missing, compression, transferOptions)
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
          if (shared !== null) {
            const theirs = await readTransfer(shared.read, batch)
            batch.forEach((hash, i) => {
              const item = theirs[i]!
              if (!item.ok || item.value !== null) sharedOut.set(hash, item)
            })
          }
          options?.signal?.throwIfAborted()
          const unshared = shared === null ? batch : batch.filter(hash => sharedOut.get(hash)?.ok !== true)
          const own = new Map<string, TransferOutcome>()
          if (unshared.length > 0 && logId !== null) {
            const marks = await readBytesMany(this.store, unshared.map(hash => LogStoreKeys.content(logId, hash)))
            options?.signal?.throwIfAborted()
            const owned = unshared.filter((_, i) => marks[i] !== null && decodeRecord<ContentMark>(marks[i]!)[0] !== ContentState.NONE)
            if (owned.length > 0) {
              const mine = await readTransfer(this.#readOwn, owned)
              owned.forEach((hash, i) => own.set(hash, mine[i]!))
              const gone = owned.filter((_, i) => { const item = mine[i]!; return item.ok && item.value === null })
              if (gone.length > 0) await this.#run(() => this.#loseContent(logId, gone)).catch(() => undefined)
            }
            // Shared content that vouches for a node and doesn't have it: then the word on what lies above it is wrong too
            const strange = shared === null ? [] : unshared.filter(hash => !owned.includes(hash)), vouched = await this.#sharedManyWhole(strange)
            const gaps = strange.filter((_, i) => vouched[i])
            if (gaps.length > 0) await this.#run(() => this.#loseContent(logId, gaps, true)).catch(() => undefined)
          }
          return { sharedOut, own }
        })()
        const out = new Map<string, Promise<Got>>()
        for (const hash of batch) {
          const got = resolved.then(({ sharedOut, own }) => {
            const theirs = sharedOut.get(hash), item = own.get(hash) ?? theirs
            // Where shared content fails, the log may have the node itself
            return item === undefined ? null : outcome(item.ok && item.value === null && theirs !== undefined ? theirs : item)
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
      const budgetBytes = options?.maxBytes !== undefined && Number.isFinite(options.maxBytes) && options.maxBytes > 0
        ? Math.min(LOG_SERVICE_CONTENT_BATCH_BYTES, Math.floor(options.maxBytes))
        : LOG_SERVICE_CONTENT_BATCH_BYTES
      const readAhead = (upcoming: readonly string[], from: number) => {
        if (reads.has(upcoming[from]!)) return
        const left = nodes.length < LOG_SERVICE_CONTENT_READ_AHEAD ? LOG_SERVICE_CONTENT_READ_AHEAD
          : Math.ceil(Math.min((budgetBytes - bytes) / bytes, (LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES - plainBytes) / plainBytes) * nodes.length * 3 / 2)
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
        if (nodes.length > 0 && (bytes + got.body.byteLength > budgetBytes ||
          plainBytes + got.plainByteLength > LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES)) return 'full'
        // The transport may mutate or transfer the returned buffer.
        nodes.push({ hash, encoded: new Uint8Array(got.body), partition: 'public', ...(options?.links === true ? { links: got.links } : {}) })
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
   * WebSockets, say) instead of their polling. `false`: nobody listens there whom the signal is for.
   */
  signalListener: ((logId: string, signal: RelayedSignal) => unknown) | null = null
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
    const log = await this.#getLog(logId)
    const pictures = await Promise.all(log.authority.began.records.filter(({ domain }) => isOpen(log.authority.began, domain)).map(async ({ domain }) => {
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
      (domainLabel(domainRecordOf(log.authority.began, ROOT_TOPIC)) === 'public' && !isBannedSigner(log.authority, principalHex)))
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
    if (isTagMail(frame)) return this.#relayTagMail(logId, frame, to)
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
    return { author: await this.#onChain(log, ring, tick.authorKeyId, tick, true), topic: LOG_PRESENCE_TOPIC, ring }
  }

  /** The author of an unsigned frame, by the next step of the chain it anchored here. `dated`: a step has its time. */
  async #onChain(log: HostLogState, ring: SignalRing, by: PrincipalId, { session, step, value }: { readonly session: string; readonly step: number; readonly value: Uint8Array }, dated: boolean): Promise<PrincipalId> {
    const chain = ring.chains.get(`${by}:${session}`), now = this.#now()
    if (chain === undefined || chain.expiresAtMs <= now || (chain.stepMs !== 0) !== dated) throw new Error('SIGNAL_CHAIN_UNKNOWN')
    if (step <= chain.step) throw new Error('SIGNAL_REQUEST_REPLAYED')
    if (step > chain.steps || (dated && Math.abs(now - (chain.issuedAtMs + step * chain.stepMs)) > REQUEST_FRESHNESS_MS)) throw new Error(`SIGNAL_REQUEST_STALE:${now}`)
    if (!checkSignalChain(chain.value, chain.step, value, step)) throw new Error('SIGNAL_REQUEST_INVALID')
    if (!await this.#canUseSignals(log, chain.author, 'signal')) throw new Error('SIGNAL_UNAUTHORIZED')
    chain.step = step
    chain.value = value
    return chain.author
  }

  /** Votes by tag, and halves of the keys for them (tag-mail.ts): each recipient who listens now gets its own part (`#signalFor`), and none is kept. */
  async #relayTagMail(logId: string, bytes: Uint8Array, to: string | null): Promise<{ readonly ring: string; readonly seq: number }> {
    const { ring, from, mail } = await this.#run(async () => {
      const log = await this.#getLog(logId)
      if (to !== null) throw new Error('SIGNAL_RECIPIENT_INVALID')
      let frame: ReturnType<typeof decodeTagMail>
      try { frame = decodeTagMail(logId, bytes) } catch (error) { throw new Error('SIGNAL_REQUEST_INVALID', { cause: error }) }
      const ring = this.#ring(logId)
      return { ring, from: await this.#onChain(log, ring, frame.author, frame, false), mail: frame.mail }
    })
    this.#emitSignal(logId, { seq: ring.seq, from, to: null, topic: LOG_VOTES_TOPIC, payload: { m: mail }, sentAtMs: this.#now() })
    return { ring: ring.id, seq: ring.seq }
  }

  /** In-process signal streams (`watchSignals`): each hears what is relayed after its request for it. */
  readonly #watchers = new Set<{ readonly logId: string; readonly signerHex: PrincipalId; readonly push: (signal: RelayedSignal) => void; readonly end: () => void }>()

  /** A relayed signal to the host's listener and to in-process watchers: a change notice as each watcher may see it (`#signalFor`). Whether somebody may have heard it. */
  #emitSignal(logId: string, signal: RelayedSignal): boolean {
    let heard = false
    try {
      heard = this.signalListener !== null && this.signalListener(logId, signal) !== false
    } catch {
      // A host's push failure is its own
    }
    const log = this.#logs.get(logId)
    for (const w of this.#watchers) {
      if (w.logId !== logId || signal.from === w.signerHex || (signal.to !== null && signal.to !== w.signerHex)) continue
      // Who was removed since hears no more, also of that
      if (log === undefined || log.state !== 'open') { if (signal.topic === LOG_CHANGED_SIGNAL) w.push(signal) } else if (this.#hearsSignals(log, w.signerHex)) { const seen = this.#signalFor(log, w.signerHex, signal); if (seen !== null) { heard = true; w.push(seen) } }
    }
    return heard
  }

  /** By the mail as it came: who gets what of it. */
  readonly #sorted = new WeakMap<object, ReturnType<typeof sortTagMail>>()
  /** A signal as `principalHex` may see it. A change notice: whole for a reader of the log, `noticeForGuest` otherwise. Votes by tag: its own part, null if there is none. */
  #signalFor(log: HostLogState, principalHex: PrincipalId, signal: RelayedSignal): RelayedSignal | null {
    if (signal.topic === LOG_VOTES_TOPIC) {
      const { m } = signal.payload as { readonly m?: readonly TagMail[] }
      // The signed frame that begins a chain: nobody but its author has a use for it
      if (m === undefined) return null
      let sorted = this.#sorted.get(m)
      if (sorted === undefined) this.#sorted.set(m, sorted = sortTagMail(m))
      const own = sorted.get(placeOf(principalHex))
      return own === undefined ? null : { ...signal, payload: { m: packTagMail(own) } }
    }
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
    let cursor = first.cursor, end!: () => void
    const ended = new Promise<void>(resolve => { end = resolve })
    signal.addEventListener('abort', end, { once: true })
    const watcher = {
      end,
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
      if (!signal.aborted) await ended
    } finally {
      signal.removeEventListener('abort', end)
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
    const seen = this.#signalFor(log, principalHex, signal)
    return seen !== null && await this.#canUseSignals(log, principalHex, 'signal_poll') ? seen : null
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
      if (signal.topic === LOG_VOTES_TOPIC) return views
      // Of any other signal #signalFor has exactly two non-null views, the original and the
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
  /** Null: not told which. */
  domains: Set<string> | null
  entries: string[] | null
  sealed: Map<string, string[]> | null
  sealedCount: number
  lockboxes: string[] | null
  votes: boolean
  /** Somebody judges entries again, where nobody did (`LogService.takeOffers`). */
  voters?: boolean
  asked: (readonly [domain: string, throughMs: number])[]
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

/** What a service gives of the content it was asked for. */
export type ContentAnswer = Awaited<ReturnType<LogService['getContent']>>

/** A log service in process (`LogService`) or across a network (`connectLogService`). */
export type LogServiceApi = {
  readonly [K in Exclude<LogServiceMethod, 'getContent' | 'holdsContent'>]: LogService[K] extends AnyFunction
    ? (...args: Parameters<LogService[K]>) => ReturnType<LogService[K]> | Promise<Awaited<ReturnType<LogService[K]>>>
    : never
} & {
  readonly getContent: (logId: string | null, hashes: readonly PublicName[], options?: Parameters<LogService['getContent']>[2]) => ReturnType<LogService['getContent']>
  readonly holdsContent: (logId: string | null, hashes: readonly PublicName[]) => ReturnType<LogService['holdsContent']>
  /** Whom requests over this connection are made out to (`SignedHostRequest.to`): the web origin it goes to, or in process the short name of the service's key. */
  readonly address: string
  /** Where it goes, as a log's list of hosts names it (`hosts`). None in process. */
  readonly url?: string
  /** The same kind of connection to another host (`url`). */
  readonly at?: (url: string) => LogServiceApi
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
    logId: string | null,
    rootHash: PublicName,
    options?: {
      readonly mediaType?: 'wasm' | 'octet-stream' | 'pack'
      readonly encoding?: 'gzip'
      readonly signal?: AbortSignal
    },
  ) => Promise<Response | null>
}
