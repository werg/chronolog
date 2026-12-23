import type { Since } from './sequence-runtime.js'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, type DomainFoldState, type TopicPage } from '@chronolog/kernel'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import type { TransferredCasNode } from './log-session-types.js'
import type { AnchorChainHead } from './log-anchors.js'
import type { AuthorityRegistersRecord, BindRegister, GuestLimits } from './datalog-authority.js'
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

/** A domain's final fold through the final cut `throughMs` (author time) and its referenced content. */
export interface LogCheckpointHeader {
  readonly format: typeof LOG_CHECKPOINT_FORMAT
  readonly logId: string
  readonly domain: string
  readonly throughMs: number
  /** Facts the fold applied (those of an earlier checkpoint included). */
  readonly entryCount: number
  readonly state: DomainFoldState
  /** Per-topic externalized public CAS topic pages (keyed by topic name); inline value slot in `state.topics` is `null`. */
  readonly topicPages?: Readonly<Record<string, CheckpointTopicPage>>
  readonly nodes: readonly string[]
  /** How many ids of the domain the log had withdrawn when the checkpoint was made: they are left out of it. */
  readonly withdrawn: number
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
   * nothing. Present exactly in such a domain.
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
    /** Digest of the ids of the facts the registers were folded from, in order (`LogAuthorityView.historyThrough`): a reader given the history knows whether it is all of it. */
    readonly history: string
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
  /** The guest limits at its time: the reader's authority may start after it. */
  readonly limits: Required<GuestLimits>
}

/** A checkpoint ready to publish: the header, its root (what a claim signs) and the content it names. */
export interface LogCheckpointBundle {
  /** Publication work only. The signed state already commits to these subtrees. */
  readonly externalPublicRoots: readonly string[]
  /** The content the state names, by root, public or sealed (`PublishedCheckpoint.content`). */
  readonly content: readonly string[]
  readonly header: LogCheckpointHeader
  readonly stateRoot: string
  readonly nodes: readonly TransferredCasNode[]
}

/** Where a domain's final fold starts when it booted from a checkpoint. */
/** `since`: when this device got it, or the oldest batch it replaced here (`SequenceBase.since`). */
export interface LogCheckpointBase extends LogCheckpointHeader { readonly stateRoot: string; readonly since?: Since }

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
  readonly since?: Since
}

export function checkpointBaseRecord(stateRoot: string, headerText: string, since?: Since): CheckpointBaseRecord {
  return { stateRoot, header: headerText, ...(since !== undefined ? { since } : {}) }
}

/**
 * The base a stored record holds, or `null` when its header no longer hashes to its root (or is
 * not a record this version writes): such a base is not the checkpoint that was verified, and the
 * cursor standing on it goes with it.
 */
export function readCheckpointBaseRecord(record: unknown): LogCheckpointBase | null {
  try {
    const { stateRoot, header, since } = record as Partial<CheckpointBaseRecord>
    if (typeof stateRoot !== 'string' || typeof header !== 'string' || checkpointStateRoot(header) !== stateRoot) return null
    const decoded = decodeLogWire(header) as LogCheckpointHeader | null
    return decoded !== null && typeof decoded === 'object' ? { ...decoded, stateRoot, ...(since !== undefined ? { since } : {}) } : null
  } catch { return null }
}

/** Whether two devices' starting points for a domain are the same checkpoint, or both the genesis. */
export function sameCheckpointBase(a: { readonly throughMs: number; readonly stateRoot: string } | undefined, b: { readonly throughMs: number; readonly stateRoot: string } | undefined): boolean {
  return a === undefined || b === undefined ? a === b : a.throughMs === b.throughMs && a.stateRoot === b.stateRoot
}

/** A checkpoint bundle's bytes (what is stored as content and fetched by readers). */
export function encodeCheckpointBundle(bundle: Pick<LogCheckpointBundle, 'header' | 'stateRoot' | 'nodes'>): Uint8Array {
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
