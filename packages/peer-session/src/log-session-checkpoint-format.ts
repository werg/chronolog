import type { Since } from './sequence-runtime.js'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import type { StateRef } from './domain-tree.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import type { AnchorChainHead } from './log-anchors.js'
import type { LogRows } from './log-rows.js'
import type { AuthorityRegistersRecord, BindRegister } from './datalog-authority.js'
import type { CheckpointSequence } from './log-session-lane.js'

/**
 * The format of a checkpoint bundle's header (`LogSession.exportCheckpoint`) and of the base a
 * device stores from it. A bundle or stored base of any other format is unreadable: a reader
 * refuses the bundle, and a device drops the base and folds the domain again from the start.
 */
export const LOG_CHECKPOINT_FORMAT = 'chronolog-checkpoint'

/** A domain's final fold through the final cut `throughMs` (author time) and its referenced content. */
export interface LogCheckpointHeader {
  readonly format: typeof LOG_CHECKPOINT_FORMAT
  readonly logId: string
  readonly domain: string
  readonly throughMs: number
  /** The state's root, and where its parts are found (domain-tree.ts). Absent for the authority, whose registers stand below. */
  readonly state?: StateRef
  /** How many ids of the domain the log had withdrawn when the checkpoint was made: they are left out of it. */
  readonly withdrawn: number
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
   * `throughMs` is then the author time every fact is decided through; the state names the facts
   * settled past it (log-rows.ts).
   */
  readonly sequence?: CheckpointSequence
  /** For `domain === 'authority'`: lossless `AuthorityRegisters.toRecord()` snapshot and active inline program bodies at `throughMs`. */
  readonly authority?: {
    readonly registers: AuthorityRegistersRecord
    /** How many statements they were folded from. */
    readonly entryCount: number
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

/** A question every device of a page asks when it opens it (`OpenLogApplicationOptions.firstQueries`). */
export interface FirstQuery { readonly topic: string; readonly input: unknown }
/** What a new device reads until it has asked them, and what it is told (`LogSession.#askFirst`). */
export interface FirstReads {
  readonly parts: readonly string[]
  /** `program`: the one that answered, by its hash. */
  readonly answers: readonly { readonly topic: string; readonly input: unknown; readonly program: string; readonly result: unknown }[]
}

/** A checkpoint ready to publish: the header, and its root, which a claim signs. Its state's parts have to be at the service before anybody can start from it. */
export interface LogCheckpointBundle {
  readonly header: LogCheckpointHeader
  readonly stateRoot: string
  /** How many entries are in it. */
  readonly count: number
  /** The parts of the state that the page asks for first (`askFirst`), then those on top, as many as go along (`FIRST_PARTS_BYTES`). Another choice of them costs a reader time and nothing else. */
  readonly first: readonly Uint8Array[]
  /** What the page's first queries answered to this state. It stays on this device. */
  readonly answers: FirstReads['answers']
  /** The content that the domain's programs are made of, for who does not have them yet. Nobody relies on it: another node than the one a binding names is passed over. */
  readonly programs: readonly Uint8Array[]
}

/** So many bytes of programs go along at most. */
export const PROGRAMS_BYTES = 2 * 1024 * 1024

/** So many bytes of a state go along with the checkpoint: a small one whole, and a reader of a larger one asks for what it looks at. */
export const FIRST_PARTS_BYTES = 96 * 1024

/** A checkpoint a fold may start from. `since`: when this device got it, or the oldest batch it replaced here (`SequenceBase.since`). */
export interface LogCheckpointBase extends LogCheckpointHeader { readonly stateRoot: string; readonly since?: Since }
/** The one a domain's final fold starts from here, with what the log goes by there, out of its state. The authority's has none. */
export interface LogBase extends LogCheckpointBase { readonly log: LogRows }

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
export function encodeCheckpointBundle(bundle: Pick<LogCheckpointBundle, 'header' | 'first' | 'programs'>): Uint8Array {
  return encodeKernelCbor({ header: encodeCheckpointHeader(bundle.header), first: bundle.first, programs: bundle.programs })
}

const CHECKPOINT_CBOR_LIMITS = Object.freeze({
  maxBytes: 128 * 1024 * 1024,
  maxTextBytes: 32 * 1024 * 1024,
  maxBlobBytes: 128 * 1024 * 1024,
})

/** A checkpoint bundle's header (as sent, and decoded) and what came along. */
export function decodeCheckpointBundle(bytes: Uint8Array): { readonly headerText: string; readonly header: LogCheckpointHeader; readonly first: readonly Uint8Array[]; readonly programs: readonly Uint8Array[] } {
  const decoded = decodeKernelCbor(bytes, CHECKPOINT_CBOR_LIMITS) as { header?: unknown; first?: unknown; programs?: unknown }
  const nodes = (of: unknown): of is Uint8Array[] => Array.isArray(of) && of.every(node => node instanceof Uint8Array)
  if (typeof decoded?.header !== 'string' || !nodes(decoded.first) || !nodes(decoded.programs)) throw new Error('CHECKPOINT_BUNDLE_MALFORMED')
  return { headerText: decoded.header, header: decodeLogWire(decoded.header) as LogCheckpointHeader, first: decoded.first, programs: decoded.programs }
}
