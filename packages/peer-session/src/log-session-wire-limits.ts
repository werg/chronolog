import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DelegationGrant, DelegationViewChanges } from './datalog-authority.js'
import { encodeLogWire } from './log-wire.js'
import type { GroupLockbox } from './log-session-identity.js'

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

/** The view name a log publishes its delegation view as, unless told otherwise. */
export const DEFAULT_DELEGATION_VIEW = 'delegation'

/** Recipients one `lockboxPresence` request asks about at most. */
export const MAX_LOCKBOX_PRESENCE = 4096

/** Entries one `readExportedView` page holds at most. */
export const MAX_EXPORTED_VIEW_READ = 4096

/** Bytes of keys and values one `readExportedView` page holds at most (beyond its first entry). */
export const EXPORTED_VIEW_PAGE_BYTES = 1024 * 1024

/** Maximum entries per restore request. */
export const RESTORE_PAGE_ENTRIES = 1024

/** The ingress rate window when a log names none. */
export const DEFAULT_INGRESS_WINDOW_MS = 60_000

/** Most roots a fork may retain when it opens. */
export const MAX_FORK_RETAINED_ROOTS = 1024

/** How far a signed service request's `issuedAtMs` may be from the service clock. */
export const REQUEST_FRESHNESS_MS = 5 * 60_000

/** Entries one `pullAfter` page carries at most: a reader pages through a long domain. */
export const PULL_PAGE_ENTRIES = 1024

/** Entries per domain a boot carries at most; the session pulls the rest page by page. */
export const BOOT_DELTA_ENTRIES = 256

/** Maximum facts to notarize in one submit request. */
export const SUBMIT_BATCH_ENTRIES = 256

/**
 * Wire bytes a session puts in one `submitEntries` call (half a hosted service's request body
 * limit), and a page of entries carries before it finishes its last statement (so a page is at
 * most twice this, plus one entry).
 */
export const LOG_BATCH_BYTES = 2 * 1024 * 1024

/** Target for a multi-node upload or download. A single larger CAS node travels alone. */
export const LOG_SERVICE_CONTENT_BATCH_BYTES = 2 * 1024 * 1024

/**
 * Most plain (inflated) bytes in one `putContent` call or `getContent` answer whose node bodies
 * are compressed: `LOG_SERVICE_CONTENT_BATCH_BYTES` bounds the bytes sent, this the bytes they
 * stand for, so a batch of compressed 4 KiB pages carries up to 4096 of them.
 */
export const LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES = 8 * LOG_SERVICE_CONTENT_BATCH_BYTES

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

/** How `lockboxPresence` names a recipient: the SHA-256 of its device key's hex, in hex. */
export function lockboxRecipientDigest(recipientHex: string): string {
  return bytesToHex(sha256Sync(utf8(recipientHex)))
}

export const isGrantList = (g: readonly DelegationGrant[] | Pick<DelegationViewChanges, 'set' | 'removed'>): g is readonly DelegationGrant[] => Array.isArray(g)

/** A final command as `LogSession.finalCommands` reads it. */
/** The topic of the service's notice that a log settled new facts (see `LogService.signalListener`). */
export const LOG_CHANGED_SIGNAL = '$log'
/**
 * The most facts and anchor statements one `$log` notice names (`LogChangeNotice`); a notice of
 * more says only that there is more, and every listener syncs on it.
 */
export const LOG_NOTICE_ITEMS = 32

/**
 * A `$log` notice's payload: a fresh `mark` (see `LogService.signalListener`), and what the service
 * appended since its previous notice: facts (domain, fact id) and anchor statements (domain,
 * statement hash). `more`: something it does not name (more items, key lockboxes, a restore). A
 * member whose links bring facts skips the sync only once it holds everything named.
 */
export interface LogChangeNotice {
  readonly mark: string
  readonly facts?: readonly (readonly [string, string])[]
  readonly anchors?: readonly (readonly [string, string])[]
  readonly more?: true
}

/** What a notice names, or null when a listener cannot tell what it holds from it (sync then). */
export function noticeItems(payload: unknown): { readonly facts: readonly (readonly [string, string])[]; readonly anchors: readonly (readonly [string, string])[] } | null {
  if (payload === null || typeof payload !== 'object') return null
  const p = payload as { readonly facts?: unknown; readonly anchors?: unknown; readonly more?: unknown }
  if (p.more !== undefined) return null
  const pairs = (v: unknown): (readonly [string, string])[] | null => {
    if (v === undefined) return []
    if (!Array.isArray(v) || v.length > LOG_NOTICE_ITEMS) return null
    const out: (readonly [string, string])[] = []
    for (const x of v as unknown[]) {
      if (!Array.isArray(x) || x.length !== 2 || typeof x[0] !== 'string' || typeof x[1] !== 'string' || !/^[0-9a-f]{64}$/u.test(x[1])) return null
      out.push([x[0], x[1]])
    }
    return out
  }
  const facts = pairs(p.facts), anchors = pairs(p.anchors)
  if (facts === null || anchors === null || facts.length + anchors.length === 0) return null
  return { facts, anchors }
}
