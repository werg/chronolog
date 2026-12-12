import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, type DomainFoldState } from '@chronolog/kernel'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import type { TransferredCasNode } from './log-session-types.js'

/**
 * The format of a checkpoint bundle's header (`LogSession.exportCheckpoint`) and of the base a
 * device stores from it. A bundle or stored base of any other format is unreadable: a reader
 * refuses the bundle, and a device drops the base and folds the domain again from the start.
 */
export const LOG_CHECKPOINT_FORMAT = 'chronolog-notary-checkpoint/v1'

/** A settled domain fold, receipt-time cut, authority cut and its referenced content. */
export interface NotaryCheckpointHeader {
  readonly format: typeof LOG_CHECKPOINT_FORMAT
  readonly logId: string
  readonly domain: string
  readonly throughMs: number
  readonly authorityThroughMs: number
  readonly entryCount: number
  readonly lastAuthorKey?: { readonly authorTime: number; readonly factId: string }
  readonly state: Omit<DomainFoldState, 'settledHeight'>
  readonly nodes: readonly string[]
  readonly withdrawn?: number
}
export interface NotaryCheckpointBase extends NotaryCheckpointHeader { readonly stateRoot: string }
export type LogCheckpointHeader = NotaryCheckpointHeader

/** A checkpoint ready to publish: the header, its root (what a claim signs) and the content it names. */
export interface LogCheckpointBundle {
  /** Publication work only. The signed state already commits to these subtrees. */
  readonly externalPublicRoots: readonly string[]
  readonly header: LogCheckpointHeader
  readonly stateRoot: string
  readonly nodes: readonly TransferredCasNode[]
}

/** Where a domain's settled fold starts when it booted from a checkpoint. */
export type LogCheckpointBase = NotaryCheckpointBase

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
