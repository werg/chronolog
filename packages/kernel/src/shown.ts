/**
 * The parts `shown/<n>` of an entry: rows of another log's state, whose word that is, and their proof (docs/SHOWN.md). What stands in them is for whoever checks
 * them (`@chronolog/state-tree/shown`); here is only their form and how much there may be.
 */
import { isStep, type Path, type StepName } from '@chronolog/canonical'
import { encodeKernelCbor } from './cbor-helper.js'
import { isDigest, signersOfWord, type EntryPart } from './entry.js'

/** Another log's domain. */
export type SourceOf = readonly [log: Uint8Array, domain: string]
export interface ShownRow {
  /** From the top of the source's domain. */
  readonly path: Path
  /** It can be taken once, and this takes it: the path in the reading domain where the taker's state lies. */
  readonly taker: Path | null
}
export interface ShownRows {
  /** The name of a source of this domain, a log that introduces itself, or null: nobody's word, and whoever reads it compares the root. */
  readonly of: string | SourceOf | null
  readonly root: Uint8Array
  /** Whose word the root is, as `readWord` has it; null: the source's record holds this root. */
  readonly word: unknown
  readonly rows: readonly ShownRow[]
  /** One for all rows. */
  readonly proof: Uint8Array
}

/** What one entry may show. Beyond it, it is refused before anybody checks a signature. */
export const MAX_SHOWN = 16
export const MAX_SHOWN_ROWS = 64
export const MAX_SHOWN_BYTES = 384 * 1024

export const isPath = (v: unknown): v is Path => Array.isArray(v) && v.length > 0 && v.length <= 256 && v.every(isStep)
const isSource = (v: unknown): v is SourceOf => Array.isArray(v) && v.length === 2 && isDigest(v[0]) && typeof v[1] === 'string' && v[1].length > 0

/** One such part, or null where it isn't of this form. */
export function readShown(part: EntryPart): ShownRows | null {
  const [, of, root, word, rows, proof, ...more] = part
  if (more.length > 0 || !(of === null || isSource(of) || (typeof of === 'string' && of.length > 0)) || !isDigest(root) || !(proof instanceof Uint8Array)) return null
  if (!Array.isArray(rows) || rows.length > MAX_SHOWN_ROWS || (word !== null && !Array.isArray(word))) return null
  // Without a record there is nothing that could hold the root, and nobody's word needs none
  if ((of === null && word !== null) || (isSource(of) && word === null)) return null
  const read: ShownRow[] = []
  for (const row of rows as unknown[]) {
    if (!Array.isArray(row) || row.length !== 2) return null
    const [path, taker] = row as readonly unknown[]
    if (!isPath(path) || !(taker === null || isPath(taker))) return null
    read.push({ path, taker })
  }
  return { of, root, word, rows: read, proof }
}

export const shownPart = (n: number, { of, root, word, rows, proof }: ShownRows): EntryPart => [`shown/${n}`, of, root, word, rows.map(r => [r.path, r.taker]), proof]

/** Whether an entry with these parts shows no more than it may. */
export function shownFits(parts: readonly EntryPart[]): boolean {
  const shown = parts.filter(([name]) => name.startsWith('shown/'))
  return shown.length <= MAX_SHOWN && shown.reduce((bytes, part) => bytes + encodeKernelCbor(part).length, 0) <= MAX_SHOWN_BYTES
}

/** Whether an entry brings something of another log: what is shown of it, or a rule for going by it. */
export const bringsSource = ({ shown, says }: { readonly shown: readonly unknown[]; readonly says: readonly { readonly relation: string }[] }): boolean => shown.length > 0 || says.some(({ relation }) => relation === 'source')

/** Whose keys one needs to check the words among these. */
export const shownSigners = (shown: readonly ShownRows[]): Uint8Array[] => shown.flatMap(({ word }) => signersOfWord(word))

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
/** A row that is taken with an entry, as the domain remembers it. */
export interface TakenRow {
  /** The source, `<log>/<domain>`: each has a map of marks of its own. */
  readonly place: string
  readonly mark: Uint8Array
  /** Up to when it can be taken, if the row says so (`ends`): the mark may go after that. */
  readonly ends: number | null
}
/** A shown part once it is checked: what a program goes by (`ctx.shown`). */
export interface Given {
  readonly of: string | SourceOf | null
  readonly root: Uint8Array
  /** Null where it is nobody's word. */
  readonly by: Omit<HeldRoot, 'root'> | null
  readonly rows: readonly GivenRow[]
}
