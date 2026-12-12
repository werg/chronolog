import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { signClaimFact } from '@chronolog/derivations'
import {
  computeDerivationHash,
  computeStatementHash,
  decodeKernelCbor,
  encodeKernelCbor,
  type DerivationRecord,
  type DomainSettlementStatement,
  type DomainFoldState,
  type SignedFact,
} from '@chronolog/kernel'
import type { AuthorityRegistersRecord } from './datalog-authority.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import type { TransferredCasNode } from './log-session-types.js'

/** The derivation a checkpoint claim of `domain` at `statement` names. */
export function checkpointDerivation(logId: string, domain: string, statement: DomainSettlementStatement): DerivationRecord {
  return {
    v: 1,
    format: 'chronolog-drv/v1',
    kind: 'checkpoint',
    fnHash: bytesToHex(sha256Sync(utf8('chronolog/checkpoint/v3'))),
    inputs: { logId, domain, statementHash: computeStatementHash(statement) },
    params: { height: statement.height },
    limits: { maxFuel: 5_000_000 },
  }
}

/**
 * The format of a checkpoint bundle's header (`LogSession.exportCheckpoint`) and of the base a
 * device stores from it. A bundle or stored base of any other format is unreadable: a reader
 * refuses the bundle, and a device drops the base and folds the domain again from the start.
 */
export const LOG_CHECKPOINT_FORMAT = 'chronolog-checkpoint/v2'

/**
 * What a checkpoint states: a domain's settled fold at one of its statements, with the authority
 * registers at the height that statement links, and the content nodes the state references.
 */
export interface LogCheckpointHeader {
  readonly format: typeof LOG_CHECKPOINT_FORMAT
  readonly logId: string
  readonly domain: string
  /** The domain statement the state stands at, its last position and its hash. */
  readonly height: number
  readonly position: number
  readonly statementHash: string
  readonly authority: { readonly height: number; readonly registers: AuthorityRegistersRecord }
  readonly state: DomainFoldState
  /** Hashes of the content nodes the bundle carries (the state's `cas:` references and their links). */
  readonly nodes: readonly string[]
  /**
   * How many facts the log had withdrawn (`withdraw`) when this state was folded without them: a
   * reader whose log withdrew more since takes a later checkpoint. Absent: none.
   */
  readonly withdrawn?: number
}

/** A checkpoint ready to publish: the header, its root (what a claim signs) and the content it names. */
export interface LogCheckpointBundle {
  readonly header: LogCheckpointHeader
  readonly stateRoot: string
  readonly nodes: readonly TransferredCasNode[]
}

/** Where a domain's settled fold starts when it booted from a checkpoint. */
export interface LogCheckpointBase {
  /** The checkpoint's format (`LOG_CHECKPOINT_FORMAT`). */
  readonly format: typeof LOG_CHECKPOINT_FORMAT
  readonly height: number
  readonly position: number
  readonly authorityHeight: number
  readonly state: DomainFoldState
  /** The header's `withdrawn`: how many withdrawn facts the state leaves out. */
  readonly withdrawn?: number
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

/** A checkpoint bundle's bytes (what is stored as content and fetched by readers). */
export function encodeCheckpointBundle(bundle: LogCheckpointBundle): Uint8Array {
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

/** Sign a checkpoint claim for a domain statement as a single-signed `SignedFact` (`publishCheckpoint`). */
export function signCheckpointClaim(params: {
  readonly logId: string
  readonly domain: string
  readonly statement: DomainSettlementStatement
  readonly stateRoot: string
  readonly signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
}): SignedFact {
  const derivationHash = computeDerivationHash(checkpointDerivation(params.logId, params.domain, params.statement))
  return signClaimFact({
    target: { kind: 'log', logId: params.logId },
    label: 'public',
    authorPublicKey: params.signer.publicKey,
    signingSeed: params.signer.signingSeed,
    claim: {
      kind: 'checkpoint',
      derivationHash,
      outputRoot: params.stateRoot,
      height: params.statement.height,
    },
  })
}
