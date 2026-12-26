/**
 * The owner's side of a state that the log knows only as commitments (docs/PRIVATE_STATE.md): the input for a program that is proved, and what its proof has to be
 * for and to open. `chronolog/private-state` keeps the log's side.
 */
import { bytesToHex, commitNote, commitState, concatBytes, hexToBytes, noteMark, noteOwner, notePath, principalOf, privateStateArgs, privateStatePurpose, type Sha256Hex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'

const sha256: Sha256Hex = bytes => bytesToHex(sha256Sync(bytes))
const number = (n: number): Uint8Array => { const out = new Uint8Array(4); new DataView(out.buffer).setUint32(0, n, true); return out }
const value = (bytes: Uint8Array): Uint8Array => concatBytes(number(bytes.length), bytes)
const hash = (hex: string): Uint8Array => { if (!/^[0-9a-f]{64}$/u.test(hex)) throw new Error('PRIVATE_STATE_HASH'); return hexToBytes(hex) }

/** What the log knows of a state: `head` of the topic's first state. `key`: 32 random bytes in hex, new for each state. */
export const privateHead = (key: string, state: Uint8Array): string => commitState(sha256, key, state)
/** By what others name the owner of `secret` when they make a note for them. The secret stays with its owner. */
export const privateNoteOwner = (secret: string): string => noteOwner(sha256, secret)
/** What the log knows of a note. Whoever makes one tells its owner `key` and `value`, and nobody else. */
export const privateNote = (note: { readonly key: string; readonly owner: string; readonly value: Uint8Array }): string => commitNote(sha256, note.key, note.owner, note.value)
/** What the log has once the note at `place` was spent. Only the owner can look for it. */
export const privateNoteMark = (secret: string, place: number): string => noteMark(sha256, secret, place)

/** What a run for `chronolog/private-state` is started with, and the fields that its proof opens. */
export function privateStateRun(at: { readonly log: string; readonly topic: string; readonly author: string; readonly says?: JsonValue }): {
  readonly purpose: Uint8Array; readonly args: readonly string[]; readonly opens: readonly ['args', 'limits', 'module', 'outcome', 'stdout']
} {
  return {
    purpose: sha256Sync(utf8(privateStatePurpose(at.log, at.topic))), args: privateStateArgs(principalOf(at.author), canonicalJson(at.says ?? null)),
    opens: ['args', 'limits', 'module', 'outcome', 'stdout'],
  }
}

/** The input of a program that moves one state on (`advance` in `chronolog-sealed-guest`). */
export const advanceInput = (step: { readonly key: string; readonly state: Uint8Array; readonly nextKey: string; readonly asks: Uint8Array }): Uint8Array =>
  concatBytes(hash(step.key), value(step.state), hash(step.nextKey), value(step.asks))

/** The input of a program that spends notes (`spend` there). `notes`: all of the topic, in order, or up to any that is later than those that are spent. */
export function spendInput({ notes, spends, makes, asks }: {
  readonly notes: readonly string[]
  readonly spends: readonly { readonly secret: string; readonly key: string; readonly value: Uint8Array; readonly place: number }[]
  readonly makes: readonly { readonly key: string; readonly owner: string; readonly value: Uint8Array }[]
  readonly asks: Uint8Array
}): Uint8Array {
  const ways = spends.map(spent => {
    if (notes[spent.place] !== privateNote({ key: spent.key, owner: privateNoteOwner(spent.secret), value: spent.value })) throw new Error('PRIVATE_STATE_NOTE')
    return notePath(sha256, notes, spent.place)
  })
  const root = ways[0]?.root ?? notePath(sha256, notes, 0).root
  return concatBytes(
    hash(root), number(spends.length), ...spends.flatMap((s, i) => [hash(s.secret), hash(s.key), value(s.value), number(s.place), ...ways[i]!.beside.map(hash)]),
    number(makes.length), ...makes.flatMap(m => [hash(m.key), hash(m.owner), value(m.value)]), value(asks),
  )
}
