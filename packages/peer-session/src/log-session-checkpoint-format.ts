import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, type DomainFoldState, type TopicPage } from '@chronolog/kernel'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import type { TransferredCasNode } from './log-session-types.js'
import type { AnchorChainHead } from './log-anchors.js'
import type { AuthorityRegistersRecord, BindRegister } from './datalog-authority.js'
import type { CheckpointSequence } from './log-session-lane.js'

/**
 * Public topic states at or above this CBOR byte length are segmented into independent public CAS
 * nodes (`LogCheckpointHeader.topicPages`) so cold readers fetch only the topics they actually touch
 * and long histories with hundreds of historical topics keep checkpoint headers O(topic count).
 */
export const CHECKPOINT_TOPIC_PAGE_INLINE_BYTES = 8192

/** Externalized CAS-backed topic page inside a public checkpoint header. */
export interface CheckpointTopicPage {
  readonly ref: string
  readonly digest: string
}

const checkpointTopicPageHashes = new WeakMap<TopicPage, string>()

/** Remember which public CAS node backs a lazy checkpoint `TopicPage` for O(1) re-export and snapshot staging. */
export function registerCheckpointTopicPage(page: TopicPage, casHash: string): TopicPage {
  checkpointTopicPageHashes.set(page, casHash)
  return page
}

/** Return the public CAS hash backing `page` if it came from a segmented checkpoint. */
export function checkpointTopicPageHash(page: TopicPage): string | undefined {
  return checkpointTopicPageHashes.get(page)
}

/**
 * The format of a checkpoint bundle's header (`LogSession.exportCheckpoint`) and of the base a
 * device stores from it. A bundle or stored base of any other format is unreadable: a reader
 * refuses the bundle, and a device drops the base and folds the domain again from the start.
 */
export const LOG_CHECKPOINT_FORMAT = 'chronolog-checkpoint/v4'

/**
 * The format before results: the same state, its topics keeping none. It is read, never written: a
 * log's service may have pruned the history behind such a checkpoint, which then is the only way in.
 */
const RESULTLESS_CHECKPOINT_FORMAT = 'chronolog-checkpoint/v3'

/** Whether this version reads a checkpoint, or a stored base, of `format`. */
export function readsCheckpointFormat(format: unknown): boolean {
  return format === LOG_CHECKPOINT_FORMAT || format === RESULTLESS_CHECKPOINT_FORMAT
}

/** A domain's final fold through the final cut `throughMs` (author time) and its referenced content. */
export interface LogCheckpointHeader {
  readonly format: typeof LOG_CHECKPOINT_FORMAT | typeof RESULTLESS_CHECKPOINT_FORMAT
  readonly logId: string
  readonly domain: string
  readonly throughMs: number
  /** Facts the fold applied (those of an earlier checkpoint included). */
  readonly entryCount: number
  readonly state: DomainFoldState
  /** Per-topic externalized public CAS topic pages (keyed by topic name); inline value slot in `state.topics` is `null`. */
  readonly topicPages?: Readonly<Record<string, CheckpointTopicPage>>
  readonly nodes: readonly string[]
  readonly withdrawn?: number
  /**
   * Every fact of the state was judged by the authority as it stood at the fact's time. Absent on a
   * domain's checkpoint from before 0.3.5: a device that had started from an authority checkpoint
   * newer than the domain's could then publish a state that lacks the writes between the two.
   * On the authority's: it names the facts the log took (`authority.accepted`).
   */
  readonly judged?: true
  /**
   * The guest facts at or before `throughMs` that the guest limits counted in a window reaching
   * past it (log-guest-quota.ts): a device starting from the checkpoint counts them with the facts
   * after the cut.
   */
  readonly guestQuota?: readonly GuestQuotaCarried[]
  /**
   * Per signer of the domain's statements, where a device starting from this checkpoint starts its
   * chain (`AnchorChainHead`: the last statement at or before `throughMs`, and the listings before it
   * the checkpoint does not settle). It reads no statement before them (docs/FINALITY.md
   * "Statements from a checkpoint"); a signer not named is read from its first statement.
   */
  readonly anchorHeads?: readonly AnchorChainHead[]
  /**
   * In a domain whose listings hide author times: the ids of facts at or before `throughMs` a signer
   * may still list after its head (`settledTailAt`), every alias, sorted. A device starting from
   * this checkpoint takes them as decided, as a replica holding them does, so such a listing holds
   * nothing. A base without it in such a domain is from before it (`LogSession.staleCheckpointBases`).
   */
  readonly settled?: readonly string[]
  /**
   * In a domain that has been on the `settled-sequence` lane: the chain position the fold stands at.
   * `throughMs` is then the author time every fact is decided through, and the facts settled past it
   * are named here, so a device starting from this checkpoint folds none of them again.
   */
  readonly sequence?: CheckpointSequence
  /** For `domain === 'authority'`: lossless `AuthorityRegisters.toRecord()` snapshot and active inline program bodies at `throughMs`. */
  readonly authority?: {
    readonly registers: AuthorityRegistersRecord
    /**
     * Which authority facts the log took through the cut (`acceptedDigest`; `entryCount` of them):
     * a reader that finds others in the service's history knows that a refused one is among them or
     * that one is missing. Set with `judged`.
     */
    readonly accepted?: string
    readonly inlineBodies?: Readonly<Record<string, Uint8Array>>
    /**
     * Bindings of programs the bindings at the cut no longer name but a topic still runs: a
     * template's instance keeps the program it was made with after the template is bound again.
     * Each is checked against its program hash; a reader restoring such a topic takes its program
     * from here (`LogAuthorityView.bindingOfProgram`), as it would from the history before the cut.
     */
    readonly programBindings?: readonly BindRegister[]
  }
}

/** A counted guest fact a checkpoint carries (`LogCheckpointHeader.guestQuota`). */
export interface GuestQuotaCarried {
  readonly id: string
  readonly t: number
  readonly key: string
  readonly account: string | null
  readonly bytes: number
}

/** A checkpoint ready to publish: the header, its root (what a claim signs) and the content it names. */
export interface LogCheckpointBundle {
  /** Publication work only. The signed state already commits to these subtrees. */
  readonly externalPublicRoots: readonly string[]
  readonly header: LogCheckpointHeader
  readonly stateRoot: string
  readonly nodes: readonly TransferredCasNode[]
}

/** Where a domain's final fold starts when it booted from a checkpoint. */
export interface LogCheckpointBase extends LogCheckpointHeader {
  readonly stateRoot: string
  /** For the authority, what this device decided itself and keeps beside the checkpoint. */
  decided?: DecidedAuthority
}

/** The authority facts through a base's cut as a device decided them: those the log took (how many, `acceptedDigest`), and the ids of those it refused. */
export interface DecidedAuthority { readonly count: number; readonly accepted: string; readonly refused: readonly string[] }

/**
 * The digest of authority facts the log took: SHA-256 over the digest so far and the next fact id,
 * in log order (`(authorTime, factId)`), from `''` on. So a device that started from a checkpoint
 * goes on from its digest without the facts behind it.
 */
export function acceptedDigest(ids: Iterable<string>, from = ''): string {
  let digest = from
  for (const id of ids) digest = bytesToHex(sha256Sync(utf8(`chronolog/authority-accepted/v1\0${digest}\0${id}`)))
  return digest
}

function decidedOf(value: unknown): DecidedAuthority | undefined {
  const d = value as Partial<DecidedAuthority> | null | undefined
  return d != null && Number.isSafeInteger(d.count) && typeof d.accepted === 'string' && Array.isArray(d.refused) && d.refused.every(id => typeof id === 'string')
    ? { count: d.count!, accepted: d.accepted, refused: d.refused } : undefined
}

/** The header a base was made from. */
export function checkpointHeaderOf({ stateRoot: _root, decided: _decided, ...header }: LogCheckpointBase): LogCheckpointHeader { return header }

/** The position of the bindings a checkpoint's fold stands under. */
export function checkpointPosition(base: Pick<LogCheckpointHeader, 'throughMs' | 'sequence'>): number {
  return base.sequence?.positionMs ?? base.throughMs
}

/**
 * A checkpoint header's encoding: the log service's wire JSON, which keeps the registers' maps
 * and sets as the service stores them. The root is the hash of exactly these bytes.
 */
export function encodeCheckpointHeader(header: LogCheckpointHeader): string {
  return encodeLogWire(header)
}

/** The root a checkpoint claim signs: the hash of its encoded header (which names its content by hash). */
export function checkpointStateRoot(header: LogCheckpointHeader | string): string {
  return bytesToHex(sha256Sync(utf8(typeof header === 'string' ? header : encodeCheckpointHeader(header))))
}

/**
 * A base as a device stores it: the exact header text its root is the hash of, so reading it back
 * verifies the state against the root again (`readCheckpointBaseRecord`).
 */
export interface CheckpointBaseRecord {
  readonly stateRoot: string
  readonly header: string
  /** `LogCheckpointBase.decided`. */
  readonly decided?: DecidedAuthority
}

export function checkpointBaseRecord(stateRoot: string, headerText: string): CheckpointBaseRecord {
  return { stateRoot, header: headerText }
}

/**
 * The base a stored record holds, or `null` when its header no longer hashes to its root (or is
 * not a record this version writes): such a base is not the checkpoint that was verified, and the
 * cursor standing on it goes with it.
 */
export function readCheckpointBaseRecord(record: unknown): LogCheckpointBase | null {
  try {
    const { stateRoot, header, decided } = record as Partial<CheckpointBaseRecord>
    if (typeof stateRoot !== 'string' || typeof header !== 'string' || checkpointStateRoot(header) !== stateRoot) return null
    const decoded = decodeLogWire(header) as LogCheckpointHeader | null
    const own = decidedOf(decided)
    return decoded !== null && typeof decoded === 'object' ? { ...decoded, stateRoot, ...(own !== undefined ? { decided: own } : {}) } : null
  } catch { return null }
}

/** Whether two devices' starting points for a domain are the same checkpoint, or both the genesis. */
export function sameCheckpointBase(a: { readonly throughMs: number; readonly stateRoot: string } | undefined, b: { readonly throughMs: number; readonly stateRoot: string } | undefined): boolean {
  return a === undefined || b === undefined ? a === b : a.throughMs === b.throughMs && a.stateRoot === b.stateRoot
}

/** A checkpoint bundle's bytes (what is stored as content and fetched by readers). */
export function encodeCheckpointBundle(bundle: Omit<LogCheckpointBundle, 'externalPublicRoots'>): Uint8Array {
  return encodeKernelCbor({ header: encodeCheckpointHeader(bundle.header), nodes: bundle.nodes })
}

const CHECKPOINT_CBOR_LIMITS = Object.freeze({
  maxBytes: 128 * 1024 * 1024,
  maxTextBytes: 32 * 1024 * 1024,
  maxBlobBytes: 128 * 1024 * 1024,
})

/** A checkpoint bundle's header (as sent, and decoded) and content nodes. */
export function decodeCheckpointBundle(bytes: Uint8Array): { readonly headerText: string; readonly header: LogCheckpointHeader; readonly nodes: readonly TransferredCasNode[] } {
  const decoded = decodeKernelCbor(bytes, CHECKPOINT_CBOR_LIMITS) as { header?: unknown; nodes?: unknown }
  if (typeof decoded?.header !== 'string' || !Array.isArray(decoded.nodes)) throw new Error('CHECKPOINT_BUNDLE_MALFORMED')
  return { headerText: decoded.header, header: decodeLogWire(decoded.header) as LogCheckpointHeader, nodes: decoded.nodes as TransferredCasNode[] }
}
