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
/** What the log knows of a note. It has a number of its own: a note is never also a state whose value begins with an owner. */
export const commitNote = (sha256: Sha256Hex, key: string, owner: string, value: Uint8Array): string => hashOf(sha256, 4, [key, owner, value])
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
export const privateStatePlace = (log: string, topic: string): string => JSON.stringify(['chronolog/private-state/v1', log, topic])
/** The arguments of the run. `author`: the id of their key. Its proof opens them, so nobody else can hand it in, and it counts for these public words only. `says`: canonical JSON.
 * `axioms`, canonical JSON too, if the topic's program is hidden and `run-axioms` answers for its runs. */
export const privateStateArgs = (author: string, says: string, axioms?: string): readonly string[] => ['private-state', author, says, ...(axioms === undefined ? [] : [axioms])]

/** Texts with a zero after each. Sandboxes have no TextDecoder. This throws at what isn't UTF-8. */
const textOf = (bytes: Uint8Array): string => decodeURIComponent(Array.from(bytes, b => `%${b.toString(16).padStart(2, '0')}`).join(''))
const ENDS = ['exit', 'signal', 'trapped', 'fuel_exhausted', 'stack_exhausted', 'module_rejected', 'deadlock']
/** What a program sees of a run that its owner hands it, in the form of `zk verify --json`. */
export interface SeenRun {
  readonly run: string
  readonly place: string
  readonly opened: { readonly program?: string; readonly rules?: string; readonly args?: readonly string[]; readonly outcome?: { readonly end: string; readonly code: number; readonly signal: number }; readonly stdout?: string }
}
/** `takeRun` without its imports, for a program that goes by what a run was asked and what it said. Null: it has another form, something in it isn't of this run, or `place` is closed. */
export function seeRun(sha256: Sha256Hex, bytes: Uint8Array): SeenRun | null {
  const number = (at: number): number => (bytes[at]! | (bytes[at + 1]! << 8) | (bytes[at + 2]! << 16)) + bytes[at + 3]! * 2 ** 24
  const hex = (of: Uint8Array): string => Array.from(of, b => b.toString(16).padStart(2, '0')).join('')
  const join = (...parts: readonly Uint8Array[]): Uint8Array => {
    const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0))
    parts.reduce((at, part) => { out.set(part, at); return at + part.length }, 0)
    return out
  }
  if (bytes.length < 516) return null
  const form = Uint8Array.from('chronolog/run/v1', c => c.charCodeAt(0)), open = new Map<number, Uint8Array>(), none = new Uint8Array(4)
  let at = 516, from = 0
  for (let n = number(512); n > 0; n--) {
    if (bytes.length < at + 40) return null
    const field = number(at), length = number(at + 36), end = at + 40 + length
    if (field > 15 || field < from || end > bytes.length) return null
    const value = bytes.subarray(at + 40, end)
    if (sha256(join(bytes.subarray(at + 4, at + 36), form, place4(field), none, place4(length), none, value)) !== hex(bytes.subarray(32 * field, 32 * field + 32))) return null
    open.set(field, value)
    at = end
    from = field + 1
  }
  const [program, rules, args, place, outcome, stdout] = [0, 1, 2, 7, 8, 9].map(field => open.get(field))
  if (at !== bytes.length || place === undefined) return null
  const half = (of: number): Uint8Array => bytesOf(sha256(bytes.subarray(256 * of, 256 * of + 256)))
  return {
    run: sha256(join(half(0), half(1))), place: hex(place),
    opened: {
      ...(program === undefined ? {} : { program: `cas:sha256-${hex(program)}` }), ...(rules === undefined ? {} : { rules: textOf(rules) }), ...(args === undefined ? {} : { args: textOf(args).split('\0').slice(0, -1) }),
      ...(outcome === undefined ? {} : { outcome: { end: ENDS[outcome[0]!] ?? '', code: outcome[1]! | (outcome[2]! << 8) | (outcome[3]! << 16) | (outcome[4]! << 24), signal: outcome[5]! } }),
      ...(stdout === undefined ? {} : { stdout: textOf(stdout) }),
    },
  }
}
