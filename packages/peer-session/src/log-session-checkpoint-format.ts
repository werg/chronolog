import type { Picture, PictureGap } from './picture.js'
import type { Since } from './sequence-runtime.js'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { hashCasNode } from '@chronolog/records'
import type { StateRef } from './domain-tree.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import type { LogRows } from './log-rows.js'
import type { CheckpointParts } from './log-session-types.js'
import type { AuthorityRegistersRecord, BindRegister } from './authority-registers.js'
import type { LogAuthorityView } from './log-authority-view.js'

/** How a device writes the bases it starts from. One of another format is dropped, and the domain read again from its start. */
export const LOG_CHECKPOINT_FORMAT = 'chronolog-checkpoint'

/** Votes by their dates and copies. */
export type EarlierVotes = readonly (readonly [atMs: number, copy: string])[]

/** A state of the authority, for whoever starts from it. */
export interface AuthorityHint {
  /** What the root stands for, whole (`authority-tree.ts`). */
  readonly registers: AuthorityRegistersRecord
  /** How many statements they were folded from. For people to look at. */
  readonly entryCount: number
  /** The bodies of inline programs in use. Each is taken by the hash a binding names. */
  readonly inlineBodies?: Readonly<Record<string, Uint8Array>>
  /**
   * Bindings of programs the bindings at the cut no longer name but a topic still runs: a
   * template's instance keeps the program it was made with after the template is bound again.
   * Each is checked against its program hash; a reader restoring such a topic takes its program
   * from here (`LogAuthorityView.bindingOfProgram`), as it would from the history before the cut.
   */
  readonly programBindings?: readonly BindRegister[]
}

/**
 * The state a device starts a domain from. Its root is what signers of the log signed (`checkRoot`), or this device's own fold came to. All else
 * here follows from what stands under that root (`baseOf`).
 */
export interface LogCheckpointBase {
  readonly format: typeof LOG_CHECKPOINT_FORMAT
  readonly logId: string
  readonly domain: string
  /** Everything dated up to then is decided, and in the state if it counts. */
  readonly throughMs: number
  /** The position in the authority its bindings are read at. */
  readonly positionMs: number
  /** What a vote says with this root: the domain's cut, and by which rights. */
  readonly cut: { readonly throughMs: number; readonly authorityMs: number }
  /** The root of the state, in hex. */
  readonly stateRoot: string
  /** How many entries of the domain are left out of it because the log withdrew them. */
  readonly withdrawn: number
  /** The height of the last batch in it, in a domain that ever had an orderer. */
  readonly height?: number
  /** The votes from before the cut that whoever starts here still needs, as the later ones go on from them (`VoteBook.startAt`). */
  readonly before: EarlierVotes
  /** Where the parts of the state are found (domain-tree.ts). Absent for the authority, whose registers stand below. */
  readonly state?: StateRef
  readonly authority?: AuthorityHint
  /** When this device got it, or the oldest batch it replaced here (`SequenceBase.since`). */
  readonly since?: Since
  /** The ids of those who signed the root; absent for a state of this device's own. */
  readonly signedBy?: readonly string[]
}
/** The one a domain's final fold starts from here, with what the log goes by there, out of its state. The authority's has none. */
export interface LogBase extends LogCheckpointBase { readonly log: LogRows }
/** The same as a device's own word. */
export const unsigned = ({ signedBy: _, ...base }: LogBase): LogBase => base

/** What a signed root says of its domain, and what stands under it. */
export function baseOf(logId: string, domain: string, { stateRoot, cut }: Pick<LogCheckpointBase, 'stateRoot' | 'cut'>, { log, ...hint }: Pick<LogCheckpointBase, 'before' | 'state' | 'authority' | 'since' | 'signedBy'> & { readonly log: LogRows }): LogBase {
  const throughMs = log.chain?.throughMs ?? cut.throughMs
  return {
    format: LOG_CHECKPOINT_FORMAT, logId, domain, throughMs, positionMs: Math.max(throughMs, log.chain?.authorityMs ?? throughMs), stateRoot, cut,
    withdrawn: log.withdrawn, ...(log.chain === null ? {} : { height: log.chain.height }), ...hint, log,
  }
}

/** What a new device reads until it has asked them, and what it is told (`SessionFinalReads.askFirst_`). */
export interface FirstReads {
  readonly parts: readonly string[]
  /** The answers, whole or not at all, and why not. */
  readonly picture: Picture | null
  readonly gaps: readonly PictureGap[]
}

/** A checkpoint ready to be signed and published. Its state's parts have to be at the service before anybody can start from it. */
export interface LogCheckpointBundle {
  readonly base: LogCheckpointBase
  /** How many entries are in it. */
  readonly count: number
  /** The parts of the state that the page asks for first (`askFirst`), then those on top, as many as go along (`FIRST_PARTS_BYTES`). Another choice of them costs a reader time and nothing else. */
  readonly first: readonly Uint8Array[]
  /** What this state answers to the page's first queries, for a page to draw from (`LogCheckpoint.picture`). */
  readonly picture: Picture | null
  readonly gaps: readonly PictureGap[]
  /** The content that the domain's programs are made of, for who does not have them yet. Nobody relies on it: another node than the one a binding names is passed over. */
  readonly programs: readonly Uint8Array[]
}

/** So many bytes of programs go along at most. */
export const PROGRAMS_BYTES = 2 * 1024 * 1024

/** So many parts of each kind are named with a checkpoint at most. */
export const NAMED_PARTS = 512

/** So many bytes of a state go along with the checkpoint: a small one whole, and a reader of a larger one asks for what it looks at. */
export const FIRST_PARTS_BYTES = 96 * 1024

/** A base as a device stores it. The digest tells a damaged record from a whole one: nobody else ever sees it. */
export interface CheckpointBaseRecord {
  readonly digest: string
  readonly base: string
}

const digestOf = (text: string): string => bytesToHex(sha256Sync(utf8(text)))

export function checkpointBaseRecord(base: LogCheckpointBase | LogBase): CheckpointBaseRecord {
  const { log: _, ...kept } = base as LogBase, text = encodeLogWire(kept)
  return { digest: digestOf(text), base: text }
}

/** The base a stored record holds, or null when it is damaged or of another format: the cursor standing on it goes with it. */
export function readCheckpointBaseRecord(record: unknown): LogCheckpointBase | null {
  try {
    const { digest, base } = record as Partial<CheckpointBaseRecord>
    if (typeof base !== 'string' || digestOf(base) !== digest) return null
    const decoded = decodeLogWire(base) as LogCheckpointBase | null
    return decoded?.format === LOG_CHECKPOINT_FORMAT ? decoded : null
  } catch { return null }
}

/** Whether two devices' starting points for a domain are the same checkpoint, or both the genesis. */
export function sameCheckpointBase(a: { readonly throughMs: number; readonly stateRoot: string } | undefined, b: { readonly throughMs: number; readonly stateRoot: string } | undefined): boolean {
  return a === undefined || b === undefined ? a === b : a.throughMs === b.throughMs && a.stateRoot === b.stateRoot
}

/** What goes along with a signed root. Nobody signs it: whoever starts there checks all of it against the root, so it can cost time and say nothing false. */
export interface CheckpointHints {
  readonly state?: StateRef
  readonly authority?: AuthorityHint
}

/** The hints' bytes (what is stored as content and fetched by readers). */
export function encodeCheckpointBundle({ base: { state, authority } }: { readonly base: CheckpointHints }): Uint8Array {
  return utf8(encodeLogWire({ ...(state === undefined ? {} : { state }), ...(authority === undefined ? {} : { authority }) }))
}

/** The names of what goes along with them (`CheckpointParts`). */
export const checkpointPartsOf = ({ first, programs }: Pick<LogCheckpointBundle, 'first' | 'programs'>): Pick<CheckpointParts, 'first' | 'programs'> => ({ first: first.map(hashCasNode), programs: programs.map(hashCasNode) })

/** The cut of the root of a domain that is decided through `throughMs` and stands on this chain, and the position its bindings are read at. */
export function standingAt(view: LogAuthorityView, domain: string, throughMs: number, { chain, withdrawn }: Pick<LogRows, 'chain' | 'withdrawn'>): Pick<LogCheckpointBase, 'cut' | 'positionMs'> {
  const positionMs = Math.max(throughMs, chain?.authorityMs ?? throughMs)
  // As of its last batch, where somebody orders the domain. By the rights there, or as of the last withdrawal it leaves out
  return { positionMs, cut: { throughMs: chain?.throughMs == null ? throughMs : chain.atMs, authorityMs: withdrawn === 0 ? positionMs : Math.max(positionMs, view.lastWithdrawalMs(domain)) } }
}

export function decodeCheckpointBundle(bytes: Uint8Array): CheckpointHints {
  let hints: unknown = null
  try { hints = decodeLogWire(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) } catch { /* below */ }
  if (typeof hints !== 'object' || hints === null || Array.isArray(hints)) throw new Error('CHECKPOINT_BUNDLE_MALFORMED')
  return hints
}
