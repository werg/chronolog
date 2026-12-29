import { bytesToHex, hexToBytes, perfCount, sha256Sync, utf8 } from '@chronolog/canonical'
import { encodeLogWire } from './log-wire.js'
import type { LogService } from './log-service-runtime.js'
import type { GivenEntry } from './log-session-types.js'
import type { GroupLockbox } from './log-session-identity.js'

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

/**
 * Whether `err` says that the service refused what was asked, so that it has none of it. False where that stays open: no answer or one too late, one
 * that something in front of the service gave for it (a 5xx, a 408), or that there is too much to do now (429).
 */
export function isRefusal(err: unknown): boolean {
  const status = (err as { status?: unknown } | null)?.status
  if (typeof status === 'number' && (status >= 500 || status === 408 || status === 429)) return false
  return !(err instanceof TypeError) && !/^LOG_SERVICE_(?:UNREACHABLE|TIMEOUT|ERROR)\b/u.test(errorMessage(err))
}

/** Recipients one `lockboxPresence` request asks about at most. */
export const MAX_LOCKBOX_PRESENCE = 4096

/** Maximum entries per restore request. */
export const COPY_PAGE_ENTRIES = 1024

/** The ingress rate window when a log names none. */
export const DEFAULT_INGRESS_WINDOW_MS = 60_000

/** How far a signed service request's `issuedAtMs` may be from the service clock. */
export const REQUEST_FRESHNESS_MS = 5 * 60_000

/** Copies one `pullAfter` names at most as handed in by the asker itself. */
export const PULL_HAVE_MAX = 128

/** Entries one `pullAfter` page carries at most: a reader pages through a long domain. */
export const PULL_PAGE_ENTRIES = 1024

/** Entries per domain a boot carries at most; the session pulls the rest page by page. */
export const BOOT_DELTA_ENTRIES = 256
/**
 * With more missing than this under the newest signed state, a device takes that state. Where the state needs one more
 * request (0.1 s away), both cost the same at about 75 entries on a computer (`page-log.check.ts`, `BENCH_BACK`), and
 * at about 20 on a device that takes four times as long for each, say a phone.
 */
export const SIGNED_AHEAD_ENTRIES = 32

/** Most certificates of the `settled-sequence` lane one `putCertificates` call takes. */
export const PUT_CERTIFICATES_BATCH = 16

/** Entries one answer about certificates names at most as missing (`CertificatePage.wants`). */
export const MAX_WANTED = 256

/** Bytes of proofs and ids one `putCertificates` call carries at most, beyond its first certificate. */
export const PUT_CERTIFICATES_BYTES = 512 * 1024

/** Facts one `submitEntries` request carries at most. */
export const SUBMIT_BATCH_ENTRIES = 256

/**
 * Wire bytes a session puts in one `submitEntries` call (half a hosted service's request body
 * limit), and a page of entries carries beyond its first entry.
 */
export const LOG_BATCH_BYTES = 2 * 1024 * 1024
/** An entry has to fit one request. Said where it is made: once it is kept, every sync would fail to deliver it. */
export function checkEntrySize(entry: Uint8Array): void {
  if (entry.length > LOG_BATCH_BYTES) throw new Error(`ENTRY_TOO_LARGE:${entry.length}>${LOG_BATCH_BYTES} (put large data in content and reference it)`)
}

/** Target for a multi-node upload or download. A single larger CAS node travels alone. */
export const LOG_SERVICE_CONTENT_BATCH_BYTES = 2 * 1024 * 1024

/**
 * Most plain (inflated) bytes in one `putContent` call or `getContent` answer whose node bodies
 * are compressed: `LOG_SERVICE_CONTENT_BATCH_BYTES` bounds the bytes sent, this the bytes they
 * stand for, so a batch of compressed 4 KiB pages carries up to 4096 of them.
 */
export const LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES = 8 * LOG_SERVICE_CONTENT_BATCH_BYTES

/**
 * Reads a `getContent` answer has out at once, ahead of the node it takes next: a host whose store
 * is a round trip away per read (an object store) answers in about 1/16 of the round trips, with
 * the same answer. At most this many reads past the answer's cut-off are made and dropped.
 */
export const LOG_SERVICE_CONTENT_READ_AHEAD = 16

/**
 * Most nodes a later read-ahead batch of a `getContent` answer reads at once: a batch is sized by
 * what the answer's budget has left (2 MiB of nodes of 512 bytes is 4,096 nodes, in four batches).
 */
export const LOG_SERVICE_CONTENT_READ_AHEAD_MAX = 1024

/** Most nodes a `getContent` answer with `closure: true` carries, and links it queues, besides the requested ones. */
export const LOG_SERVICE_CONTENT_CLOSURE_NODES = 4096

/**
 * Most hashes one `holdsContent` probe asks about. A writer asks only about the top of a large new
 * graph (its interior nodes, breadth first, and nodes it does not hold itself), never every node.
 */
export const LOG_SERVICE_HOLDS_CONTENT_HASHES = 256

/** True when a caller's options or request body list `deflate-raw` among the node encodings it reads. */
export function acceptsDeflate(options: unknown): boolean {
  const encodings = options !== null && typeof options === 'object' ? (options as { encodings?: unknown }).encodings : undefined
  return Array.isArray(encodings) && encodings.includes('deflate-raw')
}

/** `lockboxes` in runs of at most `maxBytes` on the wire (each run holds at least one). */
export function lockboxChunks(lockboxes: readonly GroupLockbox[], maxBytes: number): GroupLockbox[][] {
  const out: GroupLockbox[][] = []
  let run: GroupLockbox[] = []
  let bytes = 0
  for (const lb of lockboxes) {
    const size = encodeLogWire(lb).length + 1
    if (run.length > 0 && bytes + size > maxBytes) {
      out.push(run)
      run = []
      bytes = 0
    }
    run.push(lb)
    bytes += size
  }
  if (run.length > 0) out.push(run)
  return out
}


/** A final command as `LogSession.finalCommands` reads it. */
/** The topic of the service's notice that a log settled new facts (see `LogService.signalListener`). */
export const LOG_CHANGED_SIGNAL = '$log'
/** The topic of an entry that the service hands on to a voter (`LogService.takeOffers`); its payload is an `EntryOffer`. */
export const ENTRY_OFFER_SIGNAL = '$offer'
/** An entry of a key without a right in `domain`, as somebody handed it in. `from`: a name for the caller, or null where the host doesn't tell callers apart. */
export interface EntryOffer extends GivenEntry { readonly domain: string; readonly from: string | null }
/** Entries one change notice names at most, per part; past this a part names none (`null`) and listeners sync. */
export const NOTICE_MAX_ENTRIES = 32

/** Hex digits of a notice tag (`noticeTag`): 16 bytes. */
export const NOTICE_TAG_HEX = 32

/**
 * How a change notice names an entry the service stored: SHA-256(k ‖ id)'s first 16 bytes, in hex,
 * where k is the first 16 bytes of SHA-256("chronolog/notice-tag/v1|" logId "|" domain) and id the
 * 32 bytes of the entry's id, the one the service stores and serves (a public fact's id, a private
 * fact's envelope id). One SHA-256 block an entry (k is kept per domain). A device computes it once,
 * as it takes the entry; a listener that does not hold the entry learns neither its domain nor its id.
 */
export function noticeTag(logId: string, domain: string, entryId: string): string {
  perfCount('noticeTag')
  let byDomain = TAG_BLOCKS.get(logId)
  if (byDomain === undefined) {
    if (TAG_BLOCKS.size >= TAG_BLOCK_LOGS) TAG_BLOCKS.clear()
    TAG_BLOCKS.set(logId, byDomain = new Map<string, Uint8Array>())
  }
  let block = byDomain.get(domain)
  if (block === undefined) {
    block = new Uint8Array(TAG_KEY_BYTES + 32)
    block.set(sha256Sync(utf8(`chronolog/notice-tag/v1|${logId}|${domain}`)).subarray(0, TAG_KEY_BYTES))
    byDomain.set(domain, block)
  }
  let id: Uint8Array | null = null
  try { id = entryId.length === 64 ? hexToBytes(entryId) : null } catch { /* not hex */ }
  // Ids are 32-byte hashes; anything else is hashed whole, apart
  if (id === null) return bytesToHex(sha256Sync(utf8(`chronolog/notice-tag/v1/text|${logId}|${domain}|${entryId}`)).subarray(0, NOTICE_TAG_HEX / 2))
  block.set(id, TAG_KEY_BYTES)
  return bytesToHex(sha256Sync(block).subarray(0, NOTICE_TAG_HEX / 2))
}

/** How a change notice names a stored lockbox: `noticeTag` of the epoch and the recipient it is for. */
export function lockboxTag(logId: string, lockbox: { readonly group: string; readonly epoch: string; readonly recipientHex: string }): string {
  return noticeTag(logId, '$lockboxes', `${lockbox.group}@${lockbox.epoch}:${lockbox.recipientHex}`)
}

const TAG_KEY_BYTES = 16
/** Per log and domain, a block that holds its key k (`noticeTag`), its id bytes filled in per entry. */
const TAG_BLOCKS = new Map<string, Map<string, Uint8Array>>()
/** Logs whose blocks are kept (a service may host many): past this they are made again. */
const TAG_BLOCK_LOGS = 1024

/**
 * The payload of a change notice (`LOG_CHANGED_SIGNAL`): a fresh `mark` (a public pull names it, so
 * a cache in front of the service answers with a page made after the notice), and what the service
 * stored since its last notice, each entry by its `noticeTag`:
 *  - `entries`: the tags of entries in public domains (and authority facts); `null` past
 *    `NOTICE_MAX_ENTRIES` or after a restore;
 *  - `sealed`: for readers of the log only, the tags of entries in other domains, by domain; absent
 *    when there are none, `null` past `NOTICE_MAX_ENTRIES` or after a restore;
 *  - `lockboxes`: for readers only, the tags of the key lockboxes it stored (`lockboxTag`), so a member that
 *    could deliver the same keys knows without asking that they are there; absent when there are none, `null`
 *    past `NOTICE_MAX_ENTRIES`;
 *  - `votes`: when it stored certificates, which aren't named: a linked member that took no new vote since the notice syncs for them;
 *  - `domains`: for readers only, the domains of all it reports, entries, votes and certificates: whoever lacks something of it asks there
 *    alone. Absent after a restore, and for a guest, who asks everywhere;
 *  - `asked`: for readers only, the times somebody waits for to be closed, by domain (`askClosing`): who votes there votes soon.
 * A listener that may not read the log (a guest of a public signal domain) gets `noticeForGuest`
 * of it: public tags only, so it learns neither the log's private domains, nor their entry ids,
 * nor how many entries they took. A member with links that holds every tag need not sync: its
 * links carried them.
 */
export interface LogChangeNotice {
  readonly mark: string
  readonly entries: readonly string[] | null
  readonly sealed?: readonly (readonly [string, readonly string[]])[] | null
  readonly lockboxes?: readonly string[] | null
  readonly votes?: true
  readonly domains?: readonly string[]
  /** Somebody listens again who judges entries of keys without a right (`LogService.takeOffers`). */
  readonly voters?: true
  readonly asked?: readonly (readonly [domain: string, throughMs: number])[]
}

/** A change notice as a listener that may not read the log gets it: no `sealed` part, no `lockboxes`, no `domains`, nothing `asked`. */
export function noticeForGuest(notice: LogChangeNotice): LogChangeNotice {
  return { mark: notice.mark, entries: notice.entries, ...(notice.votes === true ? { votes: true } : {}), ...(notice.voters === true ? { voters: true } : {}) }
}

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
  'selfAdmit',
  'storeLockboxes',
  'fetchLockbox',
  'listLockboxes',
  'lockboxPresence',
  'standing',
  'getLatestCheckpoint',
  'publishCheckpoint',
  'askClosing',
  'pullAfter',
  'newsSince',
  'certificatesAfter',
  'putCertificates',
  'takeOffers',
  'submitEntries',
  'submitTogether',
  'compareCopies',
  'entriesNamed',
  'keys',
  'genesisOf',
  'giveCopy',
  'deleteLog',
  'copySize',
  'putContent',
  'getContent',
  'holdsContent',
  'contentSize',
] as const satisfies readonly (keyof LogService)[]

export type LogServiceMethod = (typeof LOG_SERVICE_METHODS)[number]
