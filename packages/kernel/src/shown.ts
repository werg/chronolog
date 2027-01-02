/**
 * The parts `shown/<n>` of an entry: rows of another log's state, whose word that is, and their proof (docs/SHOWN.md). What stands in them is for whoever checks
 * them (`@chronolog/state-tree/shown`); here is only their form and how much there may be.
 */
import { areSteps, bytesToHex, type Path, type StepName } from '@chronolog/canonical'
import { encodeKernelCbor } from './cbor-helper.js'
import { isDigest, signersOfWord, type EntryPart } from './entry.js'

/** Another log's domain. */
export type SourceOf = readonly [log: Uint8Array, domain: string]
/** A sibling domain of the same log (`of: ['self', domain]`, docs/CROSS_DOMAIN.md §2.1). */
export type SelfSource = readonly ['self', string]
export interface ShownRow {
  /** From the top of the source's domain. */
  readonly path: Path
  /** It can be taken once, and this takes it: the path in the reading domain where the taker's state lies. */
  readonly taker: Path | null
}
/** Zero-knowledge Plonky3 BLAKE3 STARK proof attached to a `shown/<n>` entry part (`docs/CROSS_DOMAIN.md §4`). */
export type ZkShownProof = readonly [
  kind: 'zk',
  verifier: string,
  statement: Uint8Array,
  stark: Uint8Array,
  anchorPath: Path,
  anchorWitness: Uint8Array,
  anchorSalt: Uint8Array | null,
]

export interface ShownRows {
  /** The name of a source of this domain, a sibling domain (`['self', domain]`), a log that introduces itself, or null: nobody's word. */
  readonly of: string | SourceOf | SelfSource | null
  readonly root: Uint8Array
  /** Whose word the root is, as `readWord` has it; null: the source's record holds this root. */
  readonly word: unknown
  readonly rows: readonly ShownRow[]
  /** Open Merkle witness (`Uint8Array`) or zero-knowledge STARK proof (`['zk', verifier, statement, stark, anchorPath, anchorWitness, anchorSalt]`). */
  readonly proof: Uint8Array | ZkShownProof
}

/** What one entry may show. Beyond it, it is refused before anybody checks a signature. */
export const MAX_SHOWN = 16
export const MAX_SHOWN_ROWS = 64
export const MAX_SHOWN_BYTES = 384 * 1024

export const isPath = (v: unknown): v is Path => Array.isArray(v) && v.length > 0 && v.length <= 256 && areSteps(v)
const isSource = (v: unknown): v is SourceOf => Array.isArray(v) && v.length === 2 && isDigest(v[0]) && typeof v[1] === 'string' && v[1].length > 0
export const isSelfSource = (v: unknown): v is SelfSource => Array.isArray(v) && v.length === 2 && v[0] === 'self' && typeof v[1] === 'string' && v[1].length > 0
export const isZkShownProof = (v: unknown): v is ZkShownProof =>
  Array.isArray(v)
  && v.length === 7
  && v[0] === 'zk'
  && typeof v[1] === 'string' && v[1].length > 0 && v[1].length <= 128
  && v[2] instanceof Uint8Array && v[2].length === 179
  && v[3] instanceof Uint8Array && v[3].length > 0
  && isPath(v[4])
  && v[5] instanceof Uint8Array && v[5].length > 0
  && (v[6] === null || isDigest(v[6]))

/** Whether two of these paths are the same. */
export const namesTwice = (paths: readonly unknown[]): boolean => new Set(paths.map(path => bytesToHex(encodeKernelCbor(path)))).size < paths.length

/** One such part, or null where it isn't of this form. */
export function readShown(part: EntryPart): ShownRows | null {
  const [, of, root, word, rows, proof, ...more] = part
  if (more.length > 0 || !(of === null || isSource(of) || isSelfSource(of) || (typeof of === 'string' && of.length > 0)) || !isDigest(root) || !(proof instanceof Uint8Array || isZkShownProof(proof))) return null
  if (!Array.isArray(rows) || rows.length > MAX_SHOWN_ROWS || (word !== null && !Array.isArray(word))) return null
  // Without a record there is nothing that could hold the root, and nobody's word needs none
  if ((of === null && word !== null) || ((isSource(of) || isSelfSource(of)) && word === null)) return null
  const read: ShownRow[] = []
  for (const row of rows as unknown[]) {
    if (!Array.isArray(row) || row.length !== 2) return null
    const [path, taker] = row as readonly unknown[]
    if (!isPath(path) || !(taker === null || isPath(taker))) return null
    read.push({ path, taker })
  }
  // A row named twice would be handed over twice, and the program be given more than the entry has bytes for
  if (namesTwice(read.map(r => r.path))) return null
  return { of, root, word, rows: read, proof }
}

export const shownPart = (n: number, { of, root, word, rows, proof }: ShownRows): EntryPart => [`shown/${n}`, of, root, word, rows.map(r => [r.path, r.taker]), proof]

/** Whether an entry with these parts shows no more than it may. */
export function shownFits(parts: readonly EntryPart[]): boolean {
  const shown = parts.filter(([name]) => name.startsWith('shown/'))
  return shown.length <= MAX_SHOWN && shown.reduce((bytes, part) => bytes + encodeKernelCbor(part).length, 0) <= MAX_SHOWN_BYTES
}

/** Whose keys one needs to check the words among these. */
export const shownSigners = (shown: readonly ShownRows[]): Uint8Array[] => shown.flatMap(({ word }) => signersOfWord(word))

/** The two slots of a seat (docs/AUTHORITY_MODEL.md §2.10) opened: this device and this cohort are in it, until then. */
export interface SeatOpened { readonly device: Uint8Array; readonly seat: number; readonly cohort: number; readonly until: number; readonly slots: Uint8Array }
/** Who says early what an authority's state is, and who signs there: from that the reader judges what the word may do (docs/SHOWN.md §1). */
export interface EarlyWord {
  readonly by: string
  /** The owner's devices and proofs at the log's last step. */
  readonly devices: readonly string[]
  readonly proofs: readonly string[]
  /** Seats under the last root that enough signers signed. */
  readonly opens: readonly SeatOpened[]
  /** Whom it names, and who takes the place of the one that signs: one of the owner's proofs puts out nobody else. */
  readonly out?: { readonly devices: readonly string[]; readonly place: string | null }
  /** Nothing but their person's sign-in, and the days, made `by` a signer. Whoever sees that may ask somebody, and goes by none of it. */
  readonly signIn?: SignInClaim
}
/** A device whose person has no other key left (docs/AUTHORITY_MODEL.md §2.15), as the log's own chain of steps shows it. */
export interface SignInClaim {
  /** The devices that its person says are lost. */
  readonly lost: readonly string[]
  /** The step after which it signs. */
  readonly step: StepName
}
/** A root whose word was checked. */
export interface HeldRoot {
  readonly root: string
  /** Up to when the source's state has everything, and by the rights as of when. */
  readonly throughMs: number
  readonly authorityMs: number
  /** The step of the source that said who signs. */
  readonly step: StepName
  /** At least so much is shown to have signed. */
  readonly weight: number
}
export interface GivenRow {
  readonly path: Path
  /** `false`: nothing stands there. */
  readonly found: false | 'value' | 'record' | 'map' | 'list' | 'text' | 'bytes'
  /** A plain value; the 64 bytes of a record; the count of a map, a list or a long text; null where nothing is. */
  readonly value: unknown
  /** Who takes the row with this entry, so nobody took it before; null: nobody. */
  readonly taken: Path | null
}
/** Verified zero-knowledge statement summary exposed to reducers (raw ~330 KB STARK bytes are never stored). */
export interface GivenZk {
  readonly verifier: string
  readonly shape: 'seat' | 'message' | 'total' | 'lasting' | 'map_message' | 'balance'
  readonly anchorPath: Path
  readonly depth: number
  readonly listRoot: Uint8Array
  readonly mark: Uint8Array
  readonly scope: Uint8Array
  readonly cohortsMask: bigint
  readonly forbiddenCohortsMask: bigint
  readonly validAtMinute: number
  /** Of a seat: its secret counts since before the first minute, and its member has been one since the second or longer. `0xffff_ffff` where that was not asked, and 0 in all other shapes. */
  readonly secretBeforeMinute: number
  readonly memberSinceMaxMinute: number
  readonly least: bigint
  readonly msgKind: number
  readonly to: number
  readonly purpose: Uint8Array
  readonly taken: Path | null
}
/** A shown part once it is checked: what a program goes by (`ctx.shown`). */
export interface Given {
  readonly of: string | SourceOf | SelfSource | null
  readonly root: Uint8Array
  /** Null where it is nobody's word. */
  readonly by: Omit<HeldRoot, 'root'> | null
  /** One key's word of its own log's authority, before that log's signers said it (`EarlyWord`). Nobody else is given one. */
  readonly early?: EarlyWord
  readonly rows: readonly GivenRow[]
  /** Present when this `shown` part carried a verified zero-knowledge STARK proof (`proof: ['zk', ...]`). */
  readonly zk?: GivenZk
}
