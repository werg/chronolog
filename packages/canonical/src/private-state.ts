/**
 * States that a log knows only as commitments (docs/PRIVATE_STATE.md), for their owner and for the program that keeps them.
 * `rust/core/sealed-guest/src/state.rs` has the same for the programs that are proved. It imports nothing: it is compiled into a standard program.
 */

/** SHA-256 in hex. */
export type Sha256Hex = (bytes: Uint8Array) => string

export const PRIVATE_STATE_FORMAT = 'chronolog-private-state/v1'
/** How many notes a topic has room for, as a power of two. */
export const NOTE_DEPTH = 32

const DIGITS = '0123456789abcdef'
const bytesOf = (hex: string): Uint8Array => Uint8Array.from({ length: hex.length / 2 }, (_, i) => DIGITS.indexOf(hex[2 * i]!) * 16 + DIGITS.indexOf(hex[2 * i + 1]!))
/** Hashes the parts after a byte that says what for. Parts in hex are hashes. */
function hashOf(sha256: Sha256Hex, use: number, parts: readonly (string | Uint8Array)[]): string {
  const all = parts.map(part => (typeof part === 'string' ? bytesOf(part) : part)), out = new Uint8Array(1 + all.reduce((n, part) => n + part.length, 0))
  out[0] = use
  let at = 1
  for (const part of all) {
    out.set(part, at)
    at += part.length
  }
  return sha256(out)
}
const place4 = (place: number): Uint8Array => Uint8Array.from([place & 255, (place >>> 8) & 255, (place >>> 16) & 255, (place >>> 24) & 255])
const node = (sha256: Sha256Hex, left: string, right: string): string => hashOf(sha256, 1, [left, right])

/** What the log knows of a value. `key`: 32 random bytes in hex, new for each value. */
export const commitState = (sha256: Sha256Hex, key: string, value: Uint8Array): string => hashOf(sha256, 0, [key, value])
/** By what others name the owner of a secret when they make a note for them. */
export const noteOwner = (sha256: Sha256Hex, secret: string): string => hashOf(sha256, 3, [secret])
export const commitNote = (sha256: Sha256Hex, key: string, owner: string, value: Uint8Array): string => hashOf(sha256, 0, [key, owner, value])
/** That the note at `place` was spent. */
export const noteMark = (sha256: Sha256Hex, secret: string, place: number): string => hashOf(sha256, 2, [secret, place4(place)])

/** Where the next note goes: how many there are, and the full halves that its way up passes. */
export interface NoteTree { readonly count: number; readonly halves: readonly string[] }
export const NO_NOTES: NoteTree = { count: 0, halves: [] }

/** Adds a note, and gives the root over all of them. Null: there is no more room. */
export function addNote(sha256: Sha256Hex, tree: NoteTree, note: string): { readonly tree: NoteTree; readonly root: string } | null {
  if (tree.count >= 2 ** NOTE_DEPTH) return null
  const halves = [...tree.halves]
  let at = note, empty = '0'.repeat(64)
  for (let level = 0, place = tree.count; level < NOTE_DEPTH; level++, place = Math.floor(place / 2)) {
    if (place % 2 === 1) at = node(sha256, halves[level]!, at)
    else {
      // Written again by each note below it, last by the one that fills it: only then does a right half come beside it
      halves[level] = at
      at = node(sha256, at, empty)
    }
    empty = node(sha256, empty, empty)
  }
  return { tree: { count: tree.count + 1, halves }, root: at }
}

/** The root over `notes`, and the 32 hashes beside the way up from the one at `place`. */
export function notePath(sha256: Sha256Hex, notes: readonly string[], place: number): { readonly root: string; readonly beside: readonly string[] } {
  const beside: string[] = []
  let row = notes, empty = '0'.repeat(64)
  for (let level = 0, at = place; level < NOTE_DEPTH; level++, at = Math.floor(at / 2)) {
    beside.push(row[at % 2 === 0 ? at + 1 : at - 1] ?? empty)
    const above = empty, below = row
    row = Array.from({ length: Math.ceil(below.length / 2) }, (_, i) => node(sha256, below[2 * i]!, below[2 * i + 1] ?? above))
    empty = node(sha256, empty, empty)
  }
  return { root: row[0] ?? empty, beside }
}

/** What a proof for a topic is made for: it is worth nothing in another one. The text is hashed. */
export const privateStatePurpose = (log: string, topic: string): string => JSON.stringify(['chronolog/private-state/v1', log, topic])
/** The arguments of the run. `author`: the id of their key. Its proof opens them, so nobody else can hand it in, and it counts for these public words only. `says`: canonical JSON.
 * `axioms`, canonical JSON too, if the topic's program is hidden and `run-axioms` answers for its runs. */
export const privateStateArgs = (author: string, says: string, axioms?: string): readonly string[] => ['private-state', author, says, ...(axioms === undefined ? [] : [axioms])]

const BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
function fromBase64(text: string): Uint8Array {
  const digits = text.replace(/=+$/u, ''), out = new Uint8Array(Math.floor((digits.length * 3) / 4))
  let held = 0, bits = 0, at = 0
  for (const digit of digits) {
    held = ((held << 6) | BASE64.indexOf(digit)) & 0xffff
    bits += 6
    if (bits >= 8) out[at++] = (held >> (bits -= 8)) & 255
  }
  return out
}
/**
 * What the owner of a sealed run opens of it, for a program: `readWasiProcessOpenings` without its imports, for values that are text. Null: it is no sealed journal, or something
 * in the openings isn't what it commits.
 */
export function openSealedJournal(sha256: Sha256Hex, journal: string, openings: readonly { readonly field: string; readonly key: string; readonly valueBase64: string }[]): { readonly purpose: string; readonly opened: Readonly<Record<string, string>> } | null {
  const said = JSON.parse(journal) as { readonly format: string; readonly purpose: string; readonly sealed: Readonly<Record<string, string>> }, opened: Record<string, string> = {}
  // The one way to write it, so no field stands in it twice
  if (JSON.stringify(said) !== journal || said.format !== 'chronolog-wasi-process-sealed/v1') return null
  const domain = 'chronolog-wasi-seal/v1', head = Uint8Array.from([0, 0, 0, domain.length, ...[...domain].map(c => c.charCodeAt(0)), 0])
  for (const { field, key, valueBase64 } of openings) {
    const value = fromBase64(valueBase64), all = new Uint8Array(head.length + 32 + value.length)
    if (!/^[0-9a-f]{64}$/u.test(key) || !Object.hasOwn(said.sealed, field) || Object.hasOwn(opened, field)) return null
    all.set(head)
    all.set(bytesOf(key), head.length)
    all.set(value, head.length + 32)
    if (sha256(all) !== said.sealed[field]) return null
    // Sandboxes have no TextDecoder. This throws at what isn't UTF-8
    opened[field] = decodeURIComponent(Array.from(value, b => `%${b.toString(16).padStart(2, '0')}`).join(''))
  }
  return { purpose: said.purpose, opened }
}
